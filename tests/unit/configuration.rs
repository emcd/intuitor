//! Unit tests for CLI parsing, TOML loading, `approots` directory precedence,
//! and fail-closed execution confinement policies.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, ColorDepth,
    Configuration, ConfinementError, LogLevel, ServeOptions,
    SpawnAuthorizationRequest,
};
use tempfile::TempDir;

fn exe_path(dir: &Path, stem: &str) -> PathBuf {
    #[cfg(windows)]
    {
        dir.join(format!("{stem}.exe"))
    }
    #[cfg(not(windows))]
    {
        dir.join(stem)
    }
}

fn make_executable(path: &Path) {
    #[cfg(windows)]
    {
        let mut pe = vec![0u8; 68];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        fs::write(path, &pe).expect("write fake PE executable");
    }
    #[cfg(not(windows))]
    {
        fs::write(path, "#!/bin/sh\nexit 0\n").expect("write fake executable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).expect("stat").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).expect("chmod 0755");
        }
    }
}

fn base_env(
    bin_dir: &Path,
    config_dir: &Path,
    cache_dir: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), bin_dir.display().to_string());
    env.insert(
        CONFIGURATION_DIRECTORY_ENVVAR.to_string(),
        config_dir.display().to_string(),
    );
    env.insert(
        CACHE_DIRECTORY_ENVVAR.to_string(),
        cache_dir.display().to_string(),
    );
    env.insert("AMBIENT_SECRET".to_string(), "topsecret".to_string());
    env.insert("COLORTERM".to_string(), "truecolor".to_string());
    env
}

fn parse_options(argv: &[&str]) -> ServeOptions {
    Cli::try_parse_from(argv)
        .expect("parse CLI args")
        .into_serve_options()
}

#[test]
fn default_cli_and_serve_alias_resolve_defaults() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    fs::create_dir_all(&cache_dir).expect("mkdir cache");
    let env = base_env(tmp.path(), &cfg_dir, &cache_dir);

    for argv in [vec!["intuitor"], vec!["intuitor", "serve"]] {
        let opts = parse_options(&argv);
        let cfg =
            Configuration::load_with_context(&opts, tmp.path(), &env, true)
                .expect("load defaults");
        assert_eq!(cfg.sessions_max, 16);
        assert_eq!(cfg.font_size, 16.0);
        assert_eq!(cfg.color_scheme, "default");
        assert_eq!(cfg.color_depth, ColorDepth::Truecolor);
        assert!(cfg.kitty_graphics_enabled);
        assert!(cfg.kitty_keyboard_enabled);
        assert_eq!(cfg.inline_bytes_max, 524_288);
        assert_eq!(cfg.capture_bytes_max, 67_108_864);
        assert_eq!(cfg.cache_files_max, 256);
        assert_eq!(cfg.shutdown_timeout_ms, 5_000);
        assert_eq!(cfg.log_level, LogLevel::Warn);
        assert_eq!(cfg.confinement.allow_grant_count(), 0);
    }
}

#[test]
fn invalid_numeric_bounds_rejected_at_startup() {
    let tmp = TempDir::new().expect("tempdir");
    let env = base_env(tmp.path(), tmp.path(), tmp.path());
    for bad in [
        vec!["intuitor", "--sessions-max", "0"],
        vec!["intuitor", "--font-size", "0"],
        vec!["intuitor", "--font-size", "100"],
        vec!["intuitor", "--inline-bytes-max", "512"],
        vec!["intuitor", "--capture-bytes-max", "1024"],
        vec!["intuitor", "--cache-files-max", "0"],
        vec!["intuitor", "--shutdown-timeout-ms", "10"],
    ] {
        let opts = parse_options(&bad);
        assert!(
            Configuration::load_with_context(&opts, tmp.path(), &env, true)
                .is_err(),
            "expected startup error for {bad:?}"
        );
    }
}

#[test]
fn cli_flag_overrides_env_and_toml_for_cache_directory() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let env_cache = tmp.path().join("env-cache");
    let cli_cache = tmp.path().join("cli-cache");
    let toml_cache = tmp.path().join("toml-cache");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    fs::write(
        cfg_dir.join("intuitor.toml"),
        format!("cache-directory = '{}'\n", toml_cache.display()),
    )
    .expect("write toml");

    let env = base_env(tmp.path(), &cfg_dir, &env_cache);
    let opts_cli = parse_options(&[
        "intuitor",
        "--cache-directory",
        cli_cache.to_str().expect("utf8"),
    ]);
    let cfg_cli =
        Configuration::load_with_context(&opts_cli, tmp.path(), &env, true)
            .expect("load cli override");
    assert_eq!(cfg_cli.cache_directory, cli_cache);

    let opts_env = parse_options(&["intuitor"]);
    let cfg_env =
        Configuration::load_with_context(&opts_env, tmp.path(), &env, true)
            .expect("load env override");
    assert_eq!(cfg_env.cache_directory, env_cache);

    let mut env_no_cache = env;
    env_no_cache.remove(CACHE_DIRECTORY_ENVVAR);
    let cfg_toml = Configuration::load_with_context(
        &opts_env,
        tmp.path(),
        &env_no_cache,
        true,
    )
    .expect("load toml cache");
    assert_eq!(cfg_toml.cache_directory, toml_cache);
}

#[test]
fn unknown_toml_key_and_missing_explicit_config_fail_fast() {
    let tmp = TempDir::new().expect("tempdir");
    let bad_toml = tmp.path().join("bad.toml");
    fs::write(&bad_toml, "max_sessions = 8\n").expect("write bad toml");
    let env = base_env(tmp.path(), tmp.path(), tmp.path());

    let opts =
        parse_options(&["intuitor", "--config", bad_toml.to_str().unwrap()]);
    let err = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect_err("unknown key must fail");
    assert!(err.to_string().contains("max_sessions"));

    let missing = tmp.path().join("missing.toml");
    let opts_missing =
        parse_options(&["intuitor", "--config", missing.to_str().unwrap()]);
    assert!(
        Configuration::load_with_context(
            &opts_missing,
            tmp.path(),
            &env,
            true
        )
        .is_err()
    );
}

#[test]
fn contradictory_confinement_flags_rejected_at_startup() {
    let tmp = TempDir::new().expect("tempdir");
    let sub = tmp.path().join("sub");
    fs::create_dir_all(&sub).expect("mkdir");
    let env = base_env(tmp.path(), tmp.path(), tmp.path());
    let sub_s = sub.to_str().unwrap();

    for bad in [
        vec!["intuitor", "--allow-cd", "--cd-constraint", sub_s],
        vec!["intuitor", "--allow-arguments", "--arguments-regex", "^a$"],
        vec![
            "intuitor",
            "--allow-envvar-assignment",
            "--envvar-regex",
            "^FOO$",
        ],
        vec!["intuitor", "--allow-command", "--command-regex", "^sh$"],
        vec![
            "intuitor",
            "--command-regex",
            "^sh$",
            "--command-path-regex",
            "^/bin/sh$",
        ],
        vec![
            "intuitor",
            "--inherit-envvar",
            "FOO",
            "--assign-envvar",
            "FOO=1",
        ],
        vec![
            "intuitor",
            "--inherit-envvar",
            "FOO",
            "--inherit-envvar",
            "FOO",
        ],
    ] {
        let opts = parse_options(&bad);
        assert!(
            Configuration::load_with_context(&opts, tmp.path(), &env, true)
                .is_err(),
            "expected startup rejection for {bad:?}"
        );
    }
}

#[test]
fn bare_and_deny_only_startup_succeed_and_deny_all_spawns() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).expect("mkdir bin");
    make_executable(&exe_path(&bin, "sh"));
    let toml_path = tmp.path().join("deny-only.toml");
    fs::write(&toml_path, "[[deny-commands]]\ncommand = \"rm\"\n")
        .expect("write toml");
    let env = base_env(&bin, tmp.path(), tmp.path());

    for opts in [
        parse_options(&["intuitor"]),
        parse_options(&["intuitor", "--config", toml_path.to_str().unwrap()]),
    ] {
        let cfg =
            Configuration::load_with_context(&opts, tmp.path(), &env, true)
                .expect("startup succeeds");
        let err = cfg
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "sh",
                args: None,
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .expect_err("default-deny must refuse spawn");
        let ConfinementError::Denied(msg) = err else {
            panic!("expected ConfinementError::Denied, got {err:?}");
        };
        assert!(msg.contains("default-deny"), "unexpected message: {msg}");
        assert!(
            msg.contains("--command-path-regex")
                && msg.contains("--cd-constraint")
                && msg.contains("[[allow-commands]]"),
            "zero-grant denial must include actionable grant hints: {msg}"
        );
    }
}

#[test]
fn partial_grants_cannot_combine_and_omitted_vs_empty_args_match() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    let work_a = tmp.path().join("work-a");
    fs::create_dir_all(&bin).expect("mkdir bin");
    fs::create_dir_all(&work_a).expect("mkdir work-a");
    make_executable(&exe_path(&bin, "cargo"));

    let toml_path = tmp.path().join("policy.toml");
    fs::write(
        &toml_path,
        format!(
            "[[allow-commands]]\n\
             command = \"cargo\"\n\
             cd-constraints = ['{}']\n\n\
             [[allow-commands]]\n\
             command = \"cargo\"\n\
             arguments-regex = \"^(run|test)$\"\n",
            work_a.display()
        ),
    )
    .expect("write policy");

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts =
        parse_options(&["intuitor", "--config", toml_path.to_str().unwrap()]);
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load policy");

    // Combined request needs cwd from entry 0 and args from entry 1 -> denied.
    let args = vec!["test".to_string()];
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "cargo",
                args: Some(&args),
                cwd: Some(&work_a),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // Entry 1 authorizes cargo ["test"] with default cwd.
    let ok = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "cargo",
            args: Some(&args),
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .expect("single complete grant succeeds");
    assert_eq!(ok.args, args);

    // Entry 0 authorizes cargo with omitted or empty args inside work_a.
    for empty_args in [None, Some(&[][..])] {
        assert!(
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: "cargo",
                    args: empty_args,
                    cwd: Some(&work_a),
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_ok()
        );
    }
}

#[test]
fn deny_per_token_override_and_path_alias_binding() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    let opt = tmp.path().join("opt");
    fs::create_dir_all(&bin).expect("mkdir bin");
    fs::create_dir_all(&opt).expect("mkdir opt");
    let editor = exe_path(&opt, "editor");
    make_executable(&editor);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&editor, bin.join("vim")).expect("symlink vim");
    #[cfg(not(unix))]
    {
        let vim_link = exe_path(&bin, "vim");
        fs::hard_link(&editor, &vim_link).expect("hardlink vim");
    }

    let toml_path = tmp.path().join("policy.toml");
    fs::write(
        &toml_path,
        format!(
            "[[allow-commands]]\n\
             command = \"vim\"\n\
             allow-arguments = true\n\n\
             [[allow-commands]]\n\
             command-path = '{}'\n\
             allow-arguments = true\n\n\
             [[deny-commands]]\n\
             command = \"vim\"\n\
             argument-regex = \"^(-c|--cmd)$\"\n",
            editor.display()
        ),
    )
    .expect("write policy");

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts =
        parse_options(&["intuitor", "--config", toml_path.to_str().unwrap()]);
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load policy");

    // Per-token deny blocks ["vim", "-c", "!id"] even via /opt/editor alias!
    let bad_args = vec!["-c".to_string(), "!id".to_string()];
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "vim",
                args: Some(&bad_args),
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
                command: editor.to_str().unwrap(),
                args: Some(&bad_args),
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // Safe arguments succeed for both bare vim and /opt/editor.
    let good_args = vec!["notes.txt".to_string()];
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "vim",
                args: Some(&good_args),
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_ok()
    );
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: editor.to_str().unwrap(),
                args: Some(&good_args),
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_ok()
    );
}

#[test]
fn omitted_cwd_under_cd_constraints_and_out_of_root_symlink_refused() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    let outside = tmp.path().join("outside");
    let sandbox = tmp.path().join("sandbox");
    let inner = sandbox.join("inner");
    fs::create_dir_all(&bin).expect("mkdir bin");
    fs::create_dir_all(&outside).expect("mkdir outside");
    fs::create_dir_all(&inner).expect("mkdir inner");
    make_executable(&exe_path(&bin, "sh"));

    #[cfg(unix)]
    let escape = {
        let link = sandbox.join("escape");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink escape");
        link
    };

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts = parse_options(&[
        "intuitor",
        "-C",
        outside.to_str().unwrap(),
        "--allow-command",
        "--cd-constraint",
        sandbox.to_str().unwrap(),
    ]);
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load policy");

    // Startup -C is outside sandbox -> omitted cwd MUST be rejected.
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "sh",
                args: None,
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // Explicit cwd inside sandbox succeeds.
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "sh",
                args: None,
                cwd: Some(&inner),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_ok()
    );

    // Out-of-root symlink inside sandbox MUST be rejected.
    #[cfg(unix)]
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "sh",
                args: None,
                cwd: Some(&escape),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );
}

#[test]
fn explicit_command_regex_subject_and_absolute_only_baseline_path() {
    let tmp = TempDir::new().expect("tempdir");
    let trusted_bin = tmp.path().join("trusted-bin");
    let untrusted = tmp.path().join("untrusted");
    fs::create_dir_all(&trusted_bin).expect("mkdir trusted");
    fs::create_dir_all(&untrusted).expect("mkdir untrusted");
    let trusted_cargo = exe_path(&trusted_bin, "cargo");
    let evil_cargo = exe_path(&untrusted, "cargo");
    make_executable(&trusted_cargo);
    make_executable(&evil_cargo);

    // Pattern contains `/` inside negated char class `[^/]` -> still bare!
    let toml_path = tmp.path().join("regex.toml");
    fs::write(
        &toml_path,
        "[[allow-commands]]\n\
         command-regex = \"^[^/]+$\"\n\
         allow-cd = true\n\
         envvar-regex = \"^PATH$\"\n",
    )
    .expect("write toml");

    // Put relative `.` BEFORE trusted_bin in baseline PATH; `.` MUST be ignored.
    let mut env = base_env(&trusted_bin, tmp.path(), tmp.path());
    let path_sep = if cfg!(windows) { ";" } else { ":" };
    env.insert(
        "PATH".to_string(),
        format!(".{path_sep}relative-bin{path_sep}{}", trusted_bin.display()),
    );
    let opts =
        parse_options(&["intuitor", "--config", toml_path.to_str().unwrap()]);
    let cfg = Configuration::load_with_context(&opts, &untrusted, &env, true)
        .expect("load policy");

    let mut runtime_env = BTreeMap::new();
    runtime_env
        .insert("PATH".to_string(), Some(untrusted.display().to_string()));
    let auth = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "cargo",
            args: None,
            cwd: Some(&untrusted),
            env: Some(&runtime_env),
            color_depth: ColorDepth::Color256,
            term: Some("xterm-custom"),
        })
        .expect("bare cargo authorized");
    assert_eq!(
        auth.executable,
        intuitor::configuration::confinement_win::normalize_canonical_path(
            fs::canonicalize(&trusted_cargo).unwrap()
        )
        .unwrap()
    );
    assert_eq!(
        auth.env.get("TERM").map(String::as_str),
        Some("xterm-custom")
    );
    assert!(!auth.env.contains_key("COLORTERM"));

    // Path-bearing request MUST NOT match bare `command-regex = "^[^/]+$"`.
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: trusted_cargo.to_str().unwrap(),
                args: None,
                cwd: None,
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );
}

#[test]
fn clear_environment_and_envvar_regex_key_only_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).expect("mkdir bin");
    make_executable(&exe_path(&bin, "tool"));

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts = parse_options(&[
        "intuitor",
        "--clear-environment",
        "--inherit-envvar",
        "PATH",
        "--assign-envvar",
        "STATIC_VAR=ok",
        "--allow-command",
        "--envvar-regex",
        "^APP_[A-Z0-9_]+$",
    ]);
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load policy");

    let mut good_env = BTreeMap::new();
    good_env.insert("APP_MODE".to_string(), Some("debug\t1".to_string()));
    let auth = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "tool",
            args: None,
            cwd: None,
            env: Some(&good_env),
            color_depth: ColorDepth::Color16,
            term: None,
        })
        .expect("authorized");
    assert!(!auth.env.contains_key("AMBIENT_SECRET"));
    assert_eq!(auth.env.get("STATIC_VAR").map(String::as_str), Some("ok"));
    assert_eq!(
        auth.env.get("APP_MODE").map(String::as_str),
        Some("debug\t1")
    );
    assert_eq!(auth.env.get("TERM").map(String::as_str), Some("xterm"));
    assert!(!auth.env.contains_key("COLORTERM"));

    // Disallowed key fails.
    let mut bad_key = BTreeMap::new();
    bad_key.insert("OTHER_VAR".to_string(), Some("1".to_string()));
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "tool",
                args: None,
                cwd: None,
                env: Some(&bad_key),
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // Control char in value fails even for allowed key.
    let mut bad_val = BTreeMap::new();
    bad_val.insert("APP_MODE".to_string(), Some("bad\nval".to_string()));
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "tool",
                args: None,
                cwd: None,
                env: Some(&bad_val),
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // Invalid typed term rejected as InvalidParameter without needing env grant.
    let err = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "tool",
            args: None,
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: Some("bad term!"),
        })
        .expect_err("invalid term");
    assert!(matches!(err, ConfinementError::InvalidParameter(_)));
}

// macOS APFS enforces valid UTF-8 filenames in the kernel (`EILSEQ`), so
// non-UTF-8 paths cannot be materialized on disk there.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn non_utf8_canonical_executable_fails_closed() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).expect("mkdir bin");
    let non_utf8_name = OsStr::from_bytes(b"prog_\xff_bin");
    let target = tmp.path().join(non_utf8_name);
    make_executable(&target);
    let alias = bin.join("utf8alias");
    std::os::unix::fs::symlink(&target, &alias).expect("symlink");

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts = parse_options(&["intuitor", "--allow-command"]);
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load policy");
    let err = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "utf8alias",
            args: None,
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .expect_err("non-UTF-8 canonical target must fail closed");
    assert!(matches!(err, ConfinementError::Denied(_)));
}

#[test]
fn relative_cd_constraint_resolves_against_startup_cd() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    let repo = tmp.path().join("repo");
    let shell_dir = tmp.path().join("shell");
    fs::create_dir_all(&bin).expect("mkdir bin");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&shell_dir).expect("mkdir shell");
    make_executable(&exe_path(&bin, "sh"));

    let env = base_env(&bin, tmp.path(), tmp.path());
    let opts = parse_options(&[
        "intuitor",
        "-C",
        repo.to_str().unwrap(),
        "--allow-command",
        "--cd-constraint",
        ".",
    ]);
    let cfg = Configuration::load_with_context(&opts, &shell_dir, &env, true)
        .expect("load policy");
    let auth = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "sh",
            args: None,
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .expect("omitted cwd resolves to startup -C matching '.' constraint");
    assert_eq!(
        auth.cwd,
        intuitor::configuration::confinement_win::normalize_canonical_path(
            fs::canonicalize(&repo).unwrap()
        )
        .unwrap()
    );
    assert!(
        cfg.confinement
            .authorize(&SpawnAuthorizationRequest {
                command: "sh",
                args: None,
                cwd: Some(&PathBuf::from(&shell_dir)),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );
}
