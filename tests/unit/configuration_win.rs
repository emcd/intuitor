//! Cross-platform unit tests for Windows confinement normalization, native PE
//! validation, conservative allow regexes, dual exact-or-folded deny regexes,
//! and native Windows NTFS case-sensitivity, junction, and envvar tests.

use std::fs;
use std::path::Path;

use intuitor::configuration::confinement_win::{
    AllowRegex, DualRegex, has_native_pe_extension, has_valid_pe_header,
    has_windows_drive_prefix, is_native_pe_executable,
    is_windows_absolute_path, is_windows_device_or_reserved_path,
    is_windows_drive_relative, strip_pe_extension,
    strip_windows_verbatim_for_comparison, windows_bare_deny_eq,
};
use tempfile::TempDir;

fn write_valid_pe(path: &Path) {
    let mut pe = vec![0u8; 68];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    fs::write(path, &pe).expect("write PE stub");
}

#[test]
fn windows_drive_relative_device_and_verbatim_normalization() {
    assert!(has_windows_drive_prefix("C:tool.exe"));
    assert!(is_windows_drive_relative("C:tool.exe"));
    assert!(is_windows_drive_relative("c:subdir"));
    assert!(is_windows_drive_relative("D:"));
    assert!(!is_windows_drive_relative(r"C:\tool.exe"));
    assert!(!is_windows_drive_relative("C:/tool.exe"));
    assert!(!is_windows_absolute_path("C:bin"));
    assert!(!is_windows_absolute_path(r".\bin"));
    assert!(is_windows_absolute_path(r"C:\Windows\System32"));
    assert!(is_windows_absolute_path(r"\\server\share\bin"));

    assert_eq!(
        strip_windows_verbatim_for_comparison(r"\\?\c:\Users\Me\tool.exe")
            .as_deref(),
        Some(r"C:\Users\Me\tool.exe")
    );
    assert_eq!(
        strip_windows_verbatim_for_comparison(r"\\?\UNC\srv\share\bin\t.exe")
            .as_deref(),
        Some(r"\\srv\share\bin\t.exe")
    );
    // Multibyte UTF-8 characters crossing byte offsets 3..4 must never panic.
    assert_eq!(
        strip_windows_verbatim_for_comparison(r"\\?\C:\école\tool.exe")
            .as_deref(),
        Some(r"C:\école\tool.exe")
    );
    assert_eq!(
        strip_windows_verbatim_for_comparison(r"\\?\UNC\srv\école\tool.exe")
            .as_deref(),
        Some(r"\\srv\école\tool.exe")
    );
    assert_eq!(strip_pe_extension("éabc"), "éabc");
    assert_eq!(strip_pe_extension("é.EXE"), "é");
    assert!(!windows_bare_deny_eq("éabc", "cmd"));

    for bad in [
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\cmd.exe",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\cmd.exe",
        r"\\?\Pipe\intuitor-test",
        r"C:\dir\CON",
        r"C:\dir\nul.txt",
        r"C:\dir\COM1.exe",
        r"C:\dir\LPT9 ",
        "CONIN$",
    ] {
        assert!(
            is_windows_device_or_reserved_path(bad),
            "expected device/reserved rejection for {bad}"
        );
        assert!(
            strip_windows_verbatim_for_comparison(bad).is_none(),
            "comparison strip must refuse {bad}"
        );
    }
}

#[test]
fn windows_native_pe_validation_rejects_scripts_and_non_pe_files() {
    let tmp = TempDir::new().expect("tempdir");
    let good_exe = tmp.path().join("tool.EXE");
    let good_com = tmp.path().join("helper.com");
    let bat = tmp.path().join("script.bat");
    let cmd = tmp.path().join("script.cmd");
    let fake_exe = tmp.path().join("fake.exe");

    write_valid_pe(&good_exe);
    write_valid_pe(&good_com);
    fs::write(&bat, "@echo off\r\necho hacked > marker\r\n").expect("bat");
    fs::write(&cmd, "@echo off\r\n").expect("cmd");
    fs::write(&fake_exe, "not a PE binary at all").expect("fake");

    assert!(has_native_pe_extension(&good_exe));
    assert!(has_valid_pe_header(&good_exe));
    assert!(is_native_pe_executable(&good_exe));
    assert!(is_native_pe_executable(&good_com));
    assert!(!is_native_pe_executable(&bat));
    assert!(!is_native_pe_executable(&cmd));
    assert!(!is_native_pe_executable(&fake_exe));
}

#[test]
fn windows_allow_regex_refuses_case_sensitive_siblings_and_kelvin_sign() {
    let exact_path =
        AllowRegex::compile("test", r"^C:\\dir\\tool\.exe$").expect("compile");
    // Unproven / case-sensitive directory: exact matching only.
    assert!(exact_path.matches_windows(r"C:\dir\tool.exe", false));
    assert!(!exact_path.matches_windows(r"C:\dir\Tool.exe", false));
    // Verified case-insensitive directory with pure-ASCII subject folds ASCII.
    assert!(exact_path.matches_windows(r"C:\dir\TOOL.EXE", true));

    // Bare command regex under unproven / case-sensitive PATH dir.
    let bare = AllowRegex::compile("test", r"^tool\.exe$").expect("compile");
    assert!(bare.matches_windows("tool.exe", false));
    assert!(!bare.matches_windows("Tool.exe", false));
    assert!(bare.matches_windows("TOOL.EXE", true));

    // Unicode Kelvin sign U+212A MUST NEVER fold to ASCII 'k'/'K' even in a
    // verified case-insensitive directory — in either direction, including
    // scoped inline Unicode flags `(?u:...)` and hex/Unicode escapes!
    let k_path =
        AllowRegex::compile("test", r"^C:\\cidir\\k\.exe$").expect("compile");
    assert!(k_path.matches_windows(r"C:\cidir\K.exe", true));
    assert!(
        !k_path.matches_windows("C:\\cidir\\\u{212A}.exe", true),
        "Kelvin sign U+212A must never match ASCII k.exe"
    );

    for reverse_pat in [
        "^\u{212A}[.]exe$",
        "^(?u:\u{212A})[.]exe$",
        r"^(?u:\x{212a})[.]exe$",
        r"^(?u:\u{212a})[.]exe$",
        r"^\x{212a}[.]exe$",
    ] {
        let rev = AllowRegex::compile("test", reverse_pat).expect("compile");
        assert!(
            !rev.matches_exact("K.exe"),
            "reverse Kelvin pattern {reverse_pat} must not exact-match K.exe"
        );
        assert!(
            !rev.matches_windows("K.exe", true),
            "reverse Kelvin pattern {reverse_pat} must not fold-match ASCII K.exe"
        );
        assert!(
            !rev.matches_windows("k.exe", true),
            "reverse Kelvin pattern {reverse_pat} must not fold-match ASCII k.exe"
        );
        assert!(
            rev.matches_windows("\u{212A}.exe", true),
            "reverse Kelvin pattern {reverse_pat} still exact-matches U+212A.exe"
        );
    }

    // Explicit inline flags (e.g., `(?-i:...)`) remain preserved without outer
    // automatic folding overriding them.
    let explicit_flag =
        AllowRegex::compile("test", r"^(?-i:Tool)[.]exe$").expect("compile");
    assert!(explicit_flag.matches_windows("Tool.exe", true));
    assert!(!explicit_flag.matches_windows("tool.exe", true));
}

#[test]
fn windows_dual_deny_regex_and_bare_literal_semantics() {
    assert!(windows_bare_deny_eq("CMD", "cmd"));
    assert!(windows_bare_deny_eq("CMD.EXE", "cmd"));
    assert!(windows_bare_deny_eq("cmd.com", "CMD"));
    assert!(!windows_bare_deny_eq("other.exe", "cmd"));

    // Exact-or-folded bare regexes.
    let cmd_bare = DualRegex::compile("test", "^cmd$").expect("compile");
    assert!(cmd_bare.matches_windows("CMD"));
    assert!(!cmd_bare.matches_windows("CMD.EXE"));

    let cmd_exe = DualRegex::compile("test", "^cmd[.]exe$").expect("compile");
    assert!(cmd_exe.matches_windows("CMD.EXE"));
    assert!(cmd_exe.matches_windows("cmd.exe"));

    // Negated class [^a] MUST still match "A" via the exact branch!
    let negated = DualRegex::compile("test", "^[^a]+$").expect("compile");
    assert!(
        negated.matches_windows("A"),
        "negated class [^a] must still match exact 'A'"
    );

    // Local inline (?i / ?-i) flags remain respected inside <PATTERN>.
    let inline =
        DualRegex::compile("test", "^(?-i:Secret)Cmd$").expect("compile");
    assert!(inline.matches_windows("SecretCMD"));
    assert!(inline.matches_windows("SecretCmd"));
    assert!(!inline.matches_windows("secretcmd"));
}

#[cfg(windows)]
mod native_windows {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use clap::Parser;
    use intuitor::configuration::confinement_win::{
        is_dir_verified_case_insensitive, normalize_canonical_path,
        verify_windows_round_trip,
    };
    use intuitor::configuration::{
        CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli,
        ColorDepth, Configuration, ConfinementError, ServeOptions,
        SpawnAuthorizationRequest,
    };
    use tempfile::TempDir;

    use super::write_valid_pe;

    fn auth_cmd(cfg: &Configuration, command: &str) -> bool {
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command,
                args: None,
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_ok()
    }

    fn parse_opts(argv: &[&str]) -> ServeOptions {
        Cli::try_parse_from(argv)
            .expect("parse CLI")
            .into_serve_options()
    }

    fn win_env(
        path_val: &str,
        cfg_dir: &Path,
        cache_dir: &Path,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("Path".to_string(), path_val.to_string());
        env.insert(
            CONFIGURATION_DIRECTORY_ENVVAR.to_string(),
            cfg_dir.display().to_string(),
        );
        env.insert(
            CACHE_DIRECTORY_ENVVAR.to_string(),
            cache_dir.display().to_string(),
        );
        env
    }

    #[test]
    fn windows_drive_relative_batch_junction_and_case_colliding_env() {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("bin");
        let sandbox = tmp.path().join("sandbox");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&bin).expect("bin");
        fs::create_dir_all(&sandbox).expect("sandbox");
        fs::create_dir_all(&outside).expect("outside");

        let ok_exe = bin.join("tool.exe");
        let bat = bin.join("helper.bat");
        let cmd = bin.join("helper.cmd");
        write_valid_pe(&ok_exe);
        fs::write(&bat, "@echo off\r\n").expect("bat");
        fs::write(&cmd, "@echo off\r\n").expect("cmd");

        // Create NTFS directory junction sandbox\escape -> outside.
        let junction = sandbox.join("escape");
        let status = Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                junction.to_str().unwrap(),
                outside.to_str().unwrap(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J must succeed");

        let env = win_env(bin.to_str().unwrap(), tmp.path(), tmp.path());
        let opts = parse_opts(&[
            "intuitor",
            "-C",
            sandbox.to_str().unwrap(),
            "--clear-environment",
            "--inherit-envvar",
            "PATH",
            "--allow-command",
            "--cd-constraint",
            sandbox.to_str().unwrap(),
            "--envvar-regex",
            "^app_[a-z]+$",
        ]);
        let cfg =
            Configuration::load_with_context(&opts, &sandbox, &env, true)
                .expect("load config");

        // Inherited ambient `Path` via `--inherit-envvar PATH` works.
        let auth = cfg
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "tool",
                args: None,
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .expect("bare tool authorized via inherited Path");
        assert_eq!(
            auth.executable,
            normalize_canonical_path(fs::canonicalize(&ok_exe).unwrap())
                .unwrap()
        );

        // Drive-relative command and cwd are refused fail-closed.
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "C:tool.exe",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "tool",
                    args: None,
                    cwd: Some(Path::new("C:subdir")),
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );

        // .bat / .cmd refused both bare and path-bearing.
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "helper",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: cmd.to_str().unwrap(),
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );

        // NTFS junction escaping sandbox is refused.
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "tool",
                    args: None,
                    cwd: Some(&junction),
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );

        // Case-insensitive allow envvar-regex permits APP_MODE, while
        // case-colliding runtime env keys are rejected.
        let mut good_env = BTreeMap::new();
        good_env.insert("APP_MODE".to_string(), Some("1".to_string()));
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "tool",
                    args: None,
                    cwd: None,
                    env: Some(&good_env),
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_ok()
        );

        let mut colliding = BTreeMap::new();
        colliding.insert("APP_MODE".to_string(), Some("1".to_string()));
        colliding.insert("app_mode".to_string(), Some("2".to_string()));
        let err = cfg
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "tool",
                args: None,
                cwd: None,
                env: Some(&colliding),
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .expect_err("case-colliding runtime env must fail");
        assert!(matches!(err, ConfinementError::Denied(_)));

        // Non-round-tripping path verification refuses mismatch.
        let canon = fs::canonicalize(&ok_exe).unwrap();
        let other = bin.join("other.exe");
        write_valid_pe(&other);
        assert!(verify_windows_round_trip(&other, &canon).is_err());
    }

    #[test]
    fn windows_isolated_allow_kelvin_sign_and_case_sensitive_siblings() {
        let tmp = TempDir::new().expect("tempdir");
        let cidir = tmp.path().join("cidir");
        fs::create_dir_all(&cidir).expect("cidir");
        assert!(
            is_dir_verified_case_insensitive(&cidir),
            "default NTFS temp dir should verify case-insensitive"
        );
        let k_exe = cidir.join("k.exe");
        let kelvin_exe = cidir.join("\u{212A}.exe");
        write_valid_pe(&k_exe);
        write_valid_pe(&kelvin_exe);

        let env = win_env(cidir.to_str().unwrap(), tmp.path(), tmp.path());

        // Isolated allow-only exact command-path for k.exe refuses U+212A.exe.
        let toml_exact = tmp.path().join("kelvin-exact.toml");
        fs::write(
            &toml_exact,
            format!(
                "[[allow-commands]]\ncommand-path = '{}'\n",
                k_exe.display()
            ),
        )
        .expect("write toml");
        let opts = parse_opts(&[
            "intuitor",
            "--config",
            toml_exact.to_str().unwrap(),
        ]);
        let cfg = Configuration::load_with_context(&opts, &cidir, &env, true)
            .expect("load");
        assert!(auth_cmd(&cfg, k_exe.to_str().unwrap()));
        assert!(
            !auth_cmd(&cfg, kelvin_exe.to_str().unwrap()),
            "allow-only exact k.exe must refuse Kelvin-sign U+212A.exe"
        );

        // Isolated allow-only command-path-regex for k.exe refuses U+212A.exe.
        let k_norm =
            normalize_canonical_path(fs::canonicalize(&k_exe).unwrap())
                .unwrap();
        let escaped = regex::escape(k_norm.to_str().unwrap());
        let toml_re = tmp.path().join("kelvin-re.toml");
        fs::write(
            &toml_re,
            format!("[[allow-commands]]\ncommand-path-regex = '{escaped}'\n"),
        )
        .expect("write toml");
        let opts_re =
            parse_opts(&["intuitor", "--config", toml_re.to_str().unwrap()]);
        let cfg_re =
            Configuration::load_with_context(&opts_re, &cidir, &env, true)
                .expect("load");
        assert!(
            !auth_cmd(&cfg_re, kelvin_exe.to_str().unwrap()),
            "allow-only command-path-regex k.exe must refuse U+212A.exe"
        );

        // Case-sensitive NTFS sibling test (must execute on Windows CI runners;
        // never silently skip).
        let csdir = tmp.path().join("csdir");
        fs::create_dir_all(&csdir).expect("csdir");
        let fsutil_out = Command::new("fsutil.exe")
            .args([
                "file",
                "setCaseSensitiveInfo",
                csdir.to_str().unwrap(),
                "enable",
            ])
            .output()
            .expect("invoke fsutil.exe");
        assert!(
            fsutil_out.status.success(),
            "fsutil setCaseSensitiveInfo enable failed (status={:?}, stdout={}, stderr={})",
            fsutil_out.status,
            String::from_utf8_lossy(&fsutil_out.stdout),
            String::from_utf8_lossy(&fsutil_out.stderr)
        );
        assert!(
            !is_dir_verified_case_insensitive(&csdir),
            "case-sensitive NTFS dir must NOT verify case-insensitive"
        );
        let lower = csdir.join("tool.exe");
        let upper = csdir.join("Tool.exe");
        write_valid_pe(&lower);
        write_valid_pe(&upper);
        let cs_env = win_env(csdir.to_str().unwrap(), tmp.path(), tmp.path());

        let lower_norm =
            normalize_canonical_path(fs::canonicalize(&lower).unwrap())
                .unwrap();
        let lower_esc = regex::escape(lower_norm.to_str().unwrap());

        // 1) Exact command-path allow-only refuses Tool.exe.
        let t1 = tmp.path().join("cs-exact.toml");
        fs::write(
            &t1,
            format!(
                "[[allow-commands]]\ncommand-path = '{}'\n",
                lower.display()
            ),
        )
        .unwrap();
        let c1 = Configuration::load_with_context(
            &parse_opts(&["intuitor", "--config", t1.to_str().unwrap()]),
            &csdir,
            &cs_env,
            true,
        )
        .unwrap();
        assert!(auth_cmd(&c1, lower.to_str().unwrap()));
        assert!(!auth_cmd(&c1, upper.to_str().unwrap()));

        // 2) command-path-regex allow-only refuses Tool.exe.
        let t2 = tmp.path().join("cs-pathre.toml");
        fs::write(
            &t2,
            format!(
                "[[allow-commands]]\ncommand-path-regex = '{lower_esc}'\n"
            ),
        )
        .unwrap();
        let c2 = Configuration::load_with_context(
            &parse_opts(&["intuitor", "--config", t2.to_str().unwrap()]),
            &csdir,
            &cs_env,
            true,
        )
        .unwrap();
        assert!(!auth_cmd(&c2, upper.to_str().unwrap()));

        // 3) Bare command-regex allow-only refuses Tool.exe.
        let t3 = tmp.path().join("cs-barere.toml");
        fs::write(&t3, "[[allow-commands]]\ncommand-regex = '^tool[.]exe$'\n")
            .unwrap();
        let c3 = Configuration::load_with_context(
            &parse_opts(&["intuitor", "--config", t3.to_str().unwrap()]),
            &csdir,
            &cs_env,
            true,
        )
        .unwrap();
        assert!(auth_cmd(&c3, "tool.exe"));
        assert!(!auth_cmd(&c3, "Tool.exe"));
    }

    #[test]
    fn windows_isolated_dual_deny_controls_with_positive_allow() {
        let tmp = TempDir::new().expect("tempdir");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&bin).expect("bin");
        let cmd_exe = bin.join("cmd.exe");
        let a_exe = bin.join("A.exe");
        let secret_exe = bin.join("SecretCMD.exe");
        let lower_secret_exe = bin.join("secretcmd.exe");
        let safe_exe = bin.join("safe.exe");
        write_valid_pe(&cmd_exe);
        write_valid_pe(&a_exe);
        write_valid_pe(&secret_exe);
        write_valid_pe(&safe_exe);
        // Note: on case-insensitive NTFS `SecretCMD.exe` and `secretcmd.exe`
        // alias the same file, so test inline flag on distinct basenames.
        let secret_ok = bin.join("lowersecret.exe");
        let _ = lower_secret_exe;
        write_valid_pe(&secret_ok);

        let env = win_env(bin.to_str().unwrap(), tmp.path(), tmp.path());

        // Helper compiling positive `--allow-command` + one isolated deny TOML.
        let run_case = |name: &str, toml: &str| {
            let p = tmp.path().join(format!("{name}.toml"));
            fs::write(&p, toml).unwrap();
            let opts = parse_opts(&[
                "intuitor",
                "--allow-command",
                "--config",
                p.to_str().unwrap(),
            ]);
            Configuration::load_with_context(&opts, &bin, &env, true).unwrap()
        };

        // (a) Exact bare deny `command = "cmd"` blocks CMD, CMD.EXE, and path.
        let ca = run_case("deny-a", "[[deny-commands]]\ncommand = 'cmd'\n");
        assert!(
            ca.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "safe",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_ok(),
            "positive allow control must pass"
        );
        for target in ["CMD", "CMD.EXE", cmd_exe.to_str().unwrap()] {
            assert!(
                ca.confinement
                    .authorize(&SpawnAuthorizationRequest {
                        command: target,
                        args: None,
                        cwd: None,
                        env: None,
                        color_depth: ColorDepth::Truecolor,
                        term: None,
                    })
                    .is_err(),
                "exact deny command='cmd' must block {target}"
            );
        }

        // (b1) `command-regex = "^cmd$"` blocks bare CMD.
        let cb1 = run_case(
            "deny-b1",
            "[[deny-commands]]\ncommand-regex = '^cmd$'\n",
        );
        assert!(
            cb1.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "CMD",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );

        // (b2) `command-regex = "^cmd[.]exe$"` blocks CMD.EXE and its path.
        let cb2 = run_case(
            "deny-b2",
            "[[deny-commands]]\ncommand-regex = '^cmd[.]exe$'\n",
        );
        for target in ["CMD.EXE", cmd_exe.to_str().unwrap()] {
            assert!(
                cb2.confinement
                    .authorize(&SpawnAuthorizationRequest {
                        command: target,
                        args: None,
                        cwd: None,
                        env: None,
                        color_depth: ColorDepth::Truecolor,
                        term: None,
                    })
                    .is_err()
            );
        }

        // (c) Negated class `^[^a]+$` denies bare "A" via exact branch!
        let cc = run_case(
            "deny-c",
            "[[deny-commands]]\ncommand-regex = '^[^a]+$'\n",
        );
        assert!(
            cc.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "A",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );

        // (d) Inline `(?-i:...)` pattern preserves local case sensitivity.
        let cd = run_case(
            "deny-d",
            "[[deny-commands]]\ncommand-regex = '^(?-i:Secret)Cmd$'\n",
        );
        assert!(
            cd.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "SecretCMD",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_err()
        );
        assert!(
            cd.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "secretcmd",
                    args: None,
                    cwd: None,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_ok(),
            "inline (?-i:Secret) must not deny lowercase secretcmd"
        );
    }
}
