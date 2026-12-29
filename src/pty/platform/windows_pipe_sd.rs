//! Private current-user-only Win32 `SECURITY_DESCRIPTOR` builder for ConPTY
//! local named pipes.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx,
    GetLengthSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken,
};

use super::WinHandle;

pub(super) struct PipeSd {
    _sid_words: Vec<u32>,
    _acl_words: Vec<u32>,
    sd: Box<SECURITY_DESCRIPTOR>,
}

impl PipeSd {
    pub(super) fn current_user_private() -> io::Result<Self> {
        let mut raw_token: HANDLE = ptr::null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &raw mut raw_token,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _token = WinHandle::from_raw(raw_token)?;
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
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user_sid =
            unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let sid_len = unsafe { GetLengthSid(user_sid) } as usize;
        if sid_len == 0 {
            return Err(io::Error::other("TokenUser SID length was zero"));
        }
        let mut sid_words = vec![0u32; sid_len.div_ceil(4)];
        unsafe {
            ptr::copy_nonoverlapping(
                user_sid.cast::<u8>(),
                sid_words.as_mut_ptr().cast::<u8>(),
                sid_len,
            );
        }
        let psid = sid_words.as_ptr() as PSID;

        let acl_bytes = std::mem::size_of::<ACL>()
            + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let acl_len = acl_bytes.div_ceil(4) * 4;
        let mut acl_words = vec![0u32; acl_len / 4];
        let acl_ptr = acl_words.as_mut_ptr().cast::<ACL>();
        if unsafe { InitializeAcl(acl_ptr, acl_len as u32, ACL_REVISION) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                psid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut sd =
            Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&raw mut *sd).cast::<std::ffi::c_void>();
        if unsafe {
            InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, psid, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            SetSecurityDescriptorControl(
                sd_ptr,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _sid_words: sid_words,
            _acl_words: acl_words,
            sd,
        })
    }

    pub(super) fn security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&raw mut *self.sd).cast(),
            bInheritHandle: 0,
        }
    }
}
