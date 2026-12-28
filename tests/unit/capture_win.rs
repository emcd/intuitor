//! Native Windows unit tests for `ArtifactCache` NTFS reparse-point
//! rejection, `TokenUser` owner binding, `SE_DACL_PROTECTED`, foreign-ACE
//! refusal, unsupported callback-ACE refusal, and no-clobber publication.

use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use intuitor::capture::cache::windows_acl::verify_windows_private_acl;
use intuitor::capture::{
    ArtifactCache, CAPTURES_SUBDIR, CaptureError, ImageFormat,
};
use tempfile::TempDir;
use uuid::Uuid;
use windows_sys::Win32::Security::Authorization::{
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_REVISION_DS,
    AddAccessAllowedAceEx, AddAce, DACL_SECURITY_INFORMATION, InitializeAcl,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

fn to_wide_null(path: &Path) -> Vec<u16> {
    OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Well-known `Everyone` (`S-1-1-0`) binary SID (12 bytes, 4-byte aligned).
const EVERYONE_SID_WORDS: [u32; 3] = [
    u32::from_le_bytes([1, 1, 0, 0]),
    u32::from_le_bytes([0, 0, 0, 1]),
    0,
];

#[test]
fn windows_cache_refuses_ntfs_junction_captures_directory() {
    let tmp = TempDir::new().expect("tempdir");
    let target = tmp.path().join("target");
    fs::create_dir_all(&target).expect("target");
    let sentinel = target.join("keep.txt");
    fs::write(&sentinel, b"untouched").expect("sentinel");

    let captures = tmp.path().join(CAPTURES_SUBDIR);
    let status = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            captures.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .status()
        .expect("mklink /J");
    assert!(status.success(), "mklink /J must succeed");

    let cache = ArtifactCache::new(tmp.path().to_path_buf(), 4);
    let err = cache
        .store(
            Uuid::new_v4(),
            1,
            ImageFormat::Png,
            &"a".repeat(64),
            b"data",
        )
        .expect_err("NTFS junction captures dir must be refused");
    assert!(matches!(err, CaptureError::CacheFailed(_)));
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(&target).unwrap().count(), 1);
}

#[test]
fn windows_cache_refuses_unprotected_foreign_and_callback_ace_directories() {
    // 1. Pre-existing directory created normally has SE_DACL_PROTECTED unset.
    let tmp_unprot = TempDir::new().expect("tempdir");
    let unprot_captures = tmp_unprot.path().join(CAPTURES_SUBDIR);
    fs::create_dir_all(&unprot_captures).expect("mkdir");
    let cache_unprot = ArtifactCache::new(tmp_unprot.path().to_path_buf(), 4);
    let err = cache_unprot
        .store(
            Uuid::new_v4(),
            1,
            ImageFormat::Png,
            &"b".repeat(64),
            b"data",
        )
        .expect_err("unprotected pre-existing DACL must be refused");
    assert!(matches!(err, CaptureError::CacheFailed(_)));

    // 2. Protected DACL granting Everyone (S-1-1-0) must be refused.
    let tmp_foreign = TempDir::new().expect("tempdir");
    let cache_foreign =
        ArtifactCache::new(tmp_foreign.path().to_path_buf(), 4);
    // Bootstrap private dir first, then replace its DACL with a protected
    // DACL granting Everyone.
    let first = cache_foreign
        .store(Uuid::new_v4(), 1, ImageFormat::Png, &"c".repeat(64), b"ok")
        .expect("initial store creates private dir");
    verify_windows_private_acl(&cache_foreign.captures_dir())
        .expect("created captures dir must verify private");
    verify_windows_private_acl(&first.path)
        .expect("published capture file must verify private");

    let wide_dir = to_wide_null(&cache_foreign.captures_dir());
    let mut acl_words = vec![0u32; 64];
    let acl_ptr = acl_words.as_mut_ptr().cast::<ACL>();
    assert_ne!(unsafe { InitializeAcl(acl_ptr, 256, ACL_REVISION) }, 0);
    assert_ne!(
        unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                EVERYONE_SID_WORDS.as_ptr() as PSID,
            )
        },
        0
    );
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide_dir.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl_ptr,
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "SetNamedSecurityInfoW(Everyone) must succeed");

    let err = cache_foreign
        .store(
            Uuid::new_v4(),
            2,
            ImageFormat::Png,
            &"d".repeat(64),
            b"data",
        )
        .expect_err("protected Everyone DACL must be refused");
    assert!(matches!(err, CaptureError::CacheFailed(_)));

    // 3. Protected DACL containing an ACCESS_ALLOWED_CALLBACK_ACE_TYPE (9)
    //    must be refused by the strict ACE-type allowlist.
    let tmp_cb = TempDir::new().expect("tempdir");
    let cache_cb = ArtifactCache::new(tmp_cb.path().to_path_buf(), 4);
    cache_cb
        .store(Uuid::new_v4(), 1, ImageFormat::Png, &"e".repeat(64), b"ok")
        .expect("initial store");

    // Build a raw ACCESS_ALLOWED_CALLBACK_ACE (type = 9, flags = 0, mask =
    // FILE_ALL_ACCESS, SID = Everyone S-1-1-0).
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
    let sid_bytes = 12usize;
    let ace_size = std::mem::size_of::<ACCESS_ALLOWED_ACE>()
        - std::mem::size_of::<u32>()
        + sid_bytes;
    let mut ace_buf = vec![0u8; ace_size];
    unsafe {
        let hdr = ace_buf.as_mut_ptr().cast::<ACE_HEADER>();
        (*hdr).AceType = ACCESS_ALLOWED_CALLBACK_ACE_TYPE;
        (*hdr).AceFlags = 0;
        (*hdr).AceSize = ace_size as u16;
        let ace = ace_buf.as_mut_ptr().cast::<ACCESS_ALLOWED_ACE>();
        (*ace).Mask = FILE_ALL_ACCESS;
        ptr::copy_nonoverlapping(
            EVERYONE_SID_WORDS.as_ptr().cast::<u8>(),
            (&raw mut (*ace).SidStart).cast::<u8>(),
            sid_bytes,
        );
    }
    let mut cb_acl_words = vec![0u32; 64];
    let cb_acl_ptr = cb_acl_words.as_mut_ptr().cast::<ACL>();
    assert_ne!(
        unsafe { InitializeAcl(cb_acl_ptr, 256, ACL_REVISION_DS) },
        0
    );
    assert_ne!(
        unsafe {
            AddAce(
                cb_acl_ptr,
                ACL_REVISION_DS,
                u32::MAX,
                ace_buf.as_ptr().cast(),
                ace_size as u32,
            )
        },
        0
    );
    let wide_cb_dir = to_wide_null(&cache_cb.captures_dir());
    let rc_cb = unsafe {
        SetNamedSecurityInfoW(
            wide_cb_dir.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            cb_acl_ptr,
            ptr::null_mut(),
        )
    };
    assert_eq!(rc_cb, 0, "SetNamedSecurityInfoW(callback ACE) must succeed");

    let err = cache_cb
        .store(
            Uuid::new_v4(),
            2,
            ImageFormat::Png,
            &"f".repeat(64),
            b"data",
        )
        .expect_err("callback ACE in protected DACL must be refused");
    assert!(matches!(err, CaptureError::CacheFailed(_)));
}
