//! Windows-specific private DACL creation, `TokenUser` owner binding,
//! `SE_DACL_PROTECTED` + strict ACE-type allowlist verification, and
//! reparse-point rejection for [`super::ArtifactCache`].

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
    AclSizeInformation, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
    GetLengthSid, GetSecurityDescriptorControl, GetTokenInformation,
    InitializeAcl, InitializeSecurityDescriptor, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    GetFileAttributesW, INVALID_FILE_ATTRIBUTES, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken,
};

use super::super::CaptureError;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct LocalAllocGuard(PSECURITY_DESCRIPTOR);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Owned, 4-byte aligned copy of the current process's `TokenUser` SID.
pub(crate) struct OwnedSid {
    words: Vec<u32>,
}

impl OwnedSid {
    pub(crate) fn current_token_user() -> Result<Self, CaptureError> {
        let mut raw_token: HANDLE = ptr::null_mut();
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &raw mut raw_token,
            )
        };
        if ok == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _token = OwnedHandle(raw_token);
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                ptr::null_mut(),
                0,
                &raw mut needed,
            );
        }
        if needed == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "GetTokenInformation(TokenUser) size query failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &raw mut needed,
            )
        };
        if ok == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "GetTokenInformation(TokenUser) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let sid_ptr = token_user.User.Sid;
        if sid_ptr.is_null() {
            return Err(CaptureError::CacheFailed(
                "TokenUser SID pointer was null".to_string(),
            ));
        }
        let sid_len = unsafe { GetLengthSid(sid_ptr) } as usize;
        if sid_len == 0 {
            return Err(CaptureError::CacheFailed(
                "TokenUser SID length was zero".to_string(),
            ));
        }
        let word_count = sid_len.div_ceil(4);
        let mut words = vec![0u32; word_count];
        unsafe {
            ptr::copy_nonoverlapping(
                sid_ptr.cast::<u8>(),
                words.as_mut_ptr().cast::<u8>(),
                sid_len,
            );
        }
        Ok(Self { words })
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.words.as_ptr() as PSID
    }

    pub(crate) fn byte_len(&self) -> usize {
        unsafe { GetLengthSid(self.as_psid()) as usize }
    }
}

/// Owned absolute security descriptor binding BOTH `Owner = TokenUser` AND a
/// protected (`SE_DACL_PROTECTED`) single-ACE DACL granting `FILE_ALL_ACCESS`
/// strictly to `TokenUser`.
struct PrivateSd {
    _user_sid: OwnedSid,
    _acl_words: Vec<u32>,
    sd: Box<SECURITY_DESCRIPTOR>,
}

impl PrivateSd {
    fn new(ace_flags: u32) -> Result<Self, CaptureError> {
        let user_sid = OwnedSid::current_token_user()?;
        let sid_len = user_sid.byte_len();
        let acl_bytes = std::mem::size_of::<ACL>()
            + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let acl_len = acl_bytes.div_ceil(4) * 4;
        let mut acl_words = vec![0u32; acl_len / 4];
        let acl_ptr = acl_words.as_mut_ptr().cast::<ACL>();

        let ok =
            unsafe { InitializeAcl(acl_ptr, acl_len as u32, ACL_REVISION) };
        if ok == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "InitializeAcl failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let ok = unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                ace_flags,
                FILE_ALL_ACCESS,
                user_sid.as_psid(),
            )
        };
        if ok == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "AddAccessAllowedAceEx failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut sd =
            Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&raw mut *sd).cast::<std::ffi::c_void>();
        if unsafe {
            InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION)
        } == 0
        {
            return Err(CaptureError::CacheFailed(format!(
                "InitializeSecurityDescriptor failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, user_sid.as_psid(), 0) }
            == 0
        {
            return Err(CaptureError::CacheFailed(format!(
                "SetSecurityDescriptorOwner failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(CaptureError::CacheFailed(format!(
                "SetSecurityDescriptorDacl failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if unsafe {
            SetSecurityDescriptorControl(
                sd_ptr,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        } == 0
        {
            return Err(CaptureError::CacheFailed(format!(
                "SetSecurityDescriptorControl(SE_DACL_PROTECTED) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self {
            _user_sid: user_sid,
            _acl_words: acl_words,
            sd,
        })
    }

    fn security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&raw mut *self.sd).cast(),
            bInheritHandle: 0,
        }
    }
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Verifies owner SID == `TokenUser`, `SE_DACL_PROTECTED` control flag set,
/// non-NULL DACL, and strict ACE-type allowlisting (accepting ONLY
/// `ACCESS_ALLOWED_ACE_TYPE` for `TokenUser` or `ACCESS_DENIED_ACE_TYPE`).
pub(crate) fn verify_security_descriptor(
    sd: PSECURITY_DESCRIPTOR,
    owner_sid: PSID,
    dacl: *const ACL,
    expected_user: &OwnedSid,
    label: &Path,
) -> Result<(), CaptureError> {
    if sd.is_null() {
        return Err(CaptureError::CacheFailed(format!(
            "security descriptor for '{}' was null",
            label.display()
        )));
    }
    if owner_sid.is_null()
        || unsafe { EqualSid(owner_sid, expected_user.as_psid()) } == 0
    {
        return Err(CaptureError::CacheFailed(format!(
            "owner SID of '{}' does not match current TokenUser",
            label.display()
        )));
    }
    let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
    let mut revision: u32 = 0;
    if unsafe {
        GetSecurityDescriptorControl(sd, &raw mut control, &raw mut revision)
    } == 0
    {
        return Err(CaptureError::CacheFailed(format!(
            "GetSecurityDescriptorControl failed for '{}': {}",
            label.display(),
            std::io::Error::last_os_error()
        )));
    }
    if (control & SE_DACL_PROTECTED) == 0 {
        return Err(CaptureError::CacheFailed(format!(
            "DACL of '{}' is not protected (SE_DACL_PROTECTED unset)",
            label.display()
        )));
    }
    if dacl.is_null() {
        return Err(CaptureError::CacheFailed(format!(
            "DACL of '{}' is NULL (grants Everyone full access)",
            label.display()
        )));
    }
    let mut size_info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(CaptureError::CacheFailed(format!(
            "GetAclInformation failed for '{}': {}",
            label.display(),
            std::io::Error::last_os_error()
        )));
    }
    for index in 0..size_info.AceCount {
        let mut ace_ptr: *mut std::ffi::c_void = ptr::null_mut();
        if unsafe { GetAce(dacl, index, &raw mut ace_ptr) } == 0
            || ace_ptr.is_null()
        {
            return Err(CaptureError::CacheFailed(format!(
                "GetAce({index}) failed for '{}'",
                label.display()
            )));
        }
        let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
        let ace_type = u32::from(header.AceType);
        if ace_type == ACCESS_ALLOWED_ACE_TYPE {
            let allow_ace = ace_ptr.cast::<ACCESS_ALLOWED_ACE>();
            let trustee_sid =
                unsafe { (&raw const (*allow_ace).SidStart) as PSID };
            if unsafe { EqualSid(trustee_sid, expected_user.as_psid()) } == 0 {
                return Err(CaptureError::CacheFailed(format!(
                    "DACL of '{}' grants access to a foreign SID",
                    label.display()
                )));
            }
        } else if ace_type == ACCESS_DENIED_ACE_TYPE {
            // Explicit deny ACEs never widen access.
        } else {
            return Err(CaptureError::CacheFailed(format!(
                "DACL of '{}' contains unsupported ACE type {ace_type}",
                label.display()
            )));
        }
    }
    Ok(())
}

/// Creates `<cache_dir>/captures/` on Windows via `CreateDirectoryW` with an
/// explicit `TokenUser` owner SID and protected (`SE_DACL_PROTECTED`)
/// inheritable owner-only DACL.
pub(crate) fn create_private_dir_windows(
    dir: &Path,
) -> Result<(), CaptureError> {
    let ace_flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    let mut private_sd = PrivateSd::new(ace_flags)?;
    let sa = private_sd.security_attributes();
    let wide = to_wide_null(dir);
    let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &raw const sa) };
    if ok == 0 {
        return Err(CaptureError::CacheFailed(format!(
            "CreateDirectoryW failed for '{}': {}",
            dir.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Verifies on Windows that `dir` is a real directory (not a reparse point /
/// symlink / NTFS junction) owned by `TokenUser` with a protected owner-only
/// DACL passing the strict ACE-type allowlist.
pub(crate) fn verify_dir_windows(dir: &Path) -> Result<(), CaptureError> {
    let wide = to_wide_null(dir);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(CaptureError::CacheFailed(format!(
            "GetFileAttributesW failed for '{}': {}",
            dir.display(),
            std::io::Error::last_os_error()
        )));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(CaptureError::CacheFailed(format!(
            "captures directory '{}' must not be a symlink or NTFS junction",
            dir.display()
        )));
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(CaptureError::CacheFailed(format!(
            "captures path '{}' is not a directory",
            dir.display()
        )));
    }

    let expected_user = OwnedSid::current_token_user()?;
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    let _sd_guard = LocalAllocGuard(sd);
    if err != 0 {
        return Err(CaptureError::CacheFailed(format!(
            "GetNamedSecurityInfoW failed for '{}' (error {err})",
            dir.display()
        )));
    }
    verify_security_descriptor(sd, owner_sid, dacl, &expected_user, dir)
}

/// Creates a Windows exclusive temp file via `CreateFileW` (`CREATE_NEW |
/// FILE_FLAG_OPEN_REPARSE_POINT`) with an explicit `TokenUser` owner SID and
/// protected owner-only DACL, verifies the created file handle via
/// `GetSecurityInfo`, and writes `bytes`.
pub(crate) fn write_exclusive_temp_windows(
    path: &Path,
    bytes: &[u8],
) -> Result<(), CaptureError> {
    let mut private_sd = PrivateSd::new(0)?;
    let sa = private_sd.security_attributes();
    let wide = to_wide_null(path);
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            &raw const sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        return Err(CaptureError::CacheFailed(format!(
            "CreateFileW failed for exclusive temp '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let mut file = unsafe { File::from_raw_handle(raw_handle) };

    let expected_user = OwnedSid::current_token_user()?;
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let err = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    let _sd_guard = LocalAllocGuard(sd);
    if err != 0 {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(CaptureError::CacheFailed(format!(
            "GetSecurityInfo failed for temp '{}' (error {err})",
            path.display()
        )));
    }
    if let Err(verify_err) =
        verify_security_descriptor(sd, owner_sid, dacl, &expected_user, path)
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(verify_err);
    }

    if let Err(source) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(CaptureError::CacheFailed(format!(
            "failed to write temp capture '{}': {source}",
            path.display()
        )));
    }
    Ok(())
}

/// Public Windows verification helper used by tests to assert that a
/// published capture file (or directory) has `Owner == TokenUser`,
/// `SE_DACL_PROTECTED`, and strictly owner-only allowed ACEs.
pub fn verify_windows_private_acl(path: &Path) -> Result<(), CaptureError> {
    let wide = to_wide_null(path);
    let expected_user = OwnedSid::current_token_user()?;
    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner_sid,
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    let _sd_guard = LocalAllocGuard(sd);
    if err != 0 {
        return Err(CaptureError::CacheFailed(format!(
            "GetNamedSecurityInfoW failed for '{}' (error {err})",
            path.display()
        )));
    }
    verify_security_descriptor(sd, owner_sid, dacl, &expected_user, path)
}
