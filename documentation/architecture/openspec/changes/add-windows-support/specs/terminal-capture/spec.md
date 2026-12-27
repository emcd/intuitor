## ADDED Requirements

### Requirement: Windows Managed Disk Artifact Cache Privacy and Reparse-Point Safety
On Windows, `ArtifactCache` SHALL assume stable trusted parent directories
above `<cache_dir>/captures/` (matching Unix cache trust scope) and enforce
explicit owner-bound (`TokenUser`, never silently inheriting a divergent
`TokenOwner` such as `BUILTIN\Administrators`), protected owner-only ACL
privacy on both the captures directory and every created capture file,
reparse-point rejection, exclusive temp-file creation, and no-clobber
publication parity on `<cache_dir>/captures/`:
- Before creating or using `<cache_dir>/captures/`, reject any NTFS reparse
  point (`FILE_ATTRIBUTE_REPARSE_POINT`, covering both symlinks and NTFS
  directory junctions) at `<cache_dir>/captures`, failing closed with
  `capture_failed` without writing or evicting.
- When `<cache_dir>/captures/` does not exist, create it lazily via
  `CreateDirectoryW` with a `SECURITY_ATTRIBUTES` descriptor explicitly binding
  BOTH owner SID (`SetSecurityDescriptorOwner(..., token_user_sid, FALSE)`) AND
  a protected DACL (`SE_DACL_PROTECTED`, blocking inherited parent permissions)
  containing a single `ACCESS_ALLOWED_ACE_TYPE` with
  `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` granting `FILE_ALL_ACCESS`
  strictly to `TokenUser`, and immediately verify the created directory's owner
  SID and protected DACL before first use.
- When `<cache_dir>/captures/` already exists (and immediately after creation),
  query its owner SID, security descriptor control, and DACL
  (`GetNamedSecurityInfoW` and `GetSecurityDescriptorControl`) and fail closed
  with `capture_failed` unless:
  1. Owner SID equals `TokenUser`;
  2. Security descriptor control has `SE_DACL_PROTECTED` set (refusing any
     unprotected pre-existing directory that could inherit later parent grants);
  3. DACL is non-NULL; and
  4. Every ACE in the DACL is an explicitly recognized safe form — ONLY
     `ACCESS_ALLOWED_ACE_TYPE` whose trustee SID equals `TokenUser` (or
     `ACCESS_DENIED_ACE_TYPE`), failing closed on any foreign grant SID or any
     unrecognized/unsupported ACE type (such as
     `ACCESS_ALLOWED_OBJECT_ACE_TYPE`, `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`,
     `ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE`, or
     `ACCESS_ALLOWED_COMPOUND_ACE_TYPE`).
- Create temporary files exclusively via `CreateFileW` with
  `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` and an explicit
  `SECURITY_ATTRIBUTES` binding BOTH owner SID (`TokenUser`) AND protected
  current-user-only DACL (`SE_DACL_PROTECTED`), verifying the created file
  handle's owner SID and protected DACL via `GetSecurityInfo` before publishing
  into Intuitor's managed filename namespace using atomic no-clobber hard-link
  publication (`fs::hard_link` + unlink temp), and evicting only excess managed
  capture regular files matching Intuitor's owned filename pattern.

#### Scenario: NTFS junction at Windows captures directory is rejected fail-closed
- **WHEN** `<cache_dir>/captures` is an NTFS directory junction pointing to
  another directory on Windows
- **THEN** `ArtifactCache::store` fails closed with `capture_failed` without
  following the junction, writing any file, or evicting any file

#### Scenario: Unprotected, foreign-ACE, or unsupported-grant-ACE pre-existing directory is rejected
- **WHEN** `<cache_dir>/captures` already exists with an unprotected DACL
  (`SE_DACL_PROTECTED` unset), OR grants access to `Everyone`/`BUILTIN\Users`,
  OR contains an unsupported grant ACE type (such as a callback or object ACE)
- **THEN** `ArtifactCache::store` fails closed with `capture_failed` without
  writing or evicting any file

#### Scenario: Published Windows capture files carry protected owner-only ACLs and never clobber
- **WHEN** `ArtifactCache::store` publishes a screenshot in a verified private
  Windows `<cache_dir>/captures/` directory
- **THEN** the published capture file has a protected (`SE_DACL_PROTECTED`)
  owner-only DACL granting access strictly to the current user SID, and a
  subsequent store targeting the same occupied filename fails closed with
  `capture_failed` without modifying the existing file
