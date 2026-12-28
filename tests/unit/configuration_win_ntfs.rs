//! Native Windows NTFS hard-link refusal and mixed-PATH prefix sensitivity
//! qualification tests (Zig-free under `--no-default-features`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use clap::Parser;
use intuitor::configuration::confinement_win::{
    is_dir_verified_case_insensitive, normalize_canonical_path,
    windows_same_file_id,
};
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, ColorDepth,
    Configuration, ServeOptions, SpawnAuthorizationRequest,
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

#[test]
fn windows_hardlink_refused_in_allow_but_denied_in_broad_deny() {
    let tmp = TempDir::new().expect("tempdir");
    let dir_a = tmp.path().join("dir_a");
    let dir_b = tmp.path().join("dir_b");
    fs::create_dir_all(&dir_a).expect("dir_a");
    fs::create_dir_all(&dir_b).expect("dir_b");

    let tool_a = dir_a.join("tool.exe");
    let other_a = dir_a.join("other.exe");
    let alias_b = dir_b.join("alias.exe");
    write_valid_pe(&tool_a);
    fs::hard_link(&tool_a, &other_a).expect("same-dir hard link");
    fs::hard_link(&tool_a, &alias_b).expect("cross-dir hard link");
    assert!(
        windows_same_file_id(&tool_a, &alias_b),
        "hard links must share identical NTFS FileId"
    );

    let env = win_env(dir_a.to_str().unwrap(), tmp.path(), tmp.path());

    // Isolated allow-only exact command-path for dir_a\tool.exe:
    // - exact and case-variant in verified CI dir_a succeed,
    // - different-directory hard link dir_b\alias.exe MUST be refused,
    // - same-directory different-name hard link dir_a\other.exe refused.
    let allow_toml = tmp.path().join("allow-hl.toml");
    fs::write(
        &allow_toml,
        format!(
            "[[allow-commands]]\ncommand-path = '{}'\n",
            tool_a.display()
        ),
    )
    .unwrap();
    let cfg_allow = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", allow_toml.to_str().unwrap()]),
        &dir_a,
        &env,
        true,
    )
    .unwrap();
    assert!(auth_cmd(&cfg_allow, tool_a.to_str().unwrap()));
    assert!(auth_cmd(
        &cfg_allow,
        dir_a.join("TOOL.EXE").to_str().unwrap()
    ));
    assert!(
        !auth_cmd(&cfg_allow, alias_b.to_str().unwrap()),
        "different-directory hard link must NOT bypass allow command-path"
    );
    assert!(
        !auth_cmd(&cfg_allow, other_a.to_str().unwrap()),
        "different-name hard link must NOT bypass allow command-path"
    );

    // Broad deny preserves FileId coverage against hard-link aliases.
    let deny_toml = tmp.path().join("deny-hl.toml");
    fs::write(
        &deny_toml,
        format!("[[deny-commands]]\ncommand-path = '{}'\n", tool_a.display()),
    )
    .unwrap();
    let cfg_deny = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--config",
            deny_toml.to_str().unwrap(),
        ]),
        &dir_a,
        &env,
        true,
    )
    .unwrap();
    assert!(
        !auth_cmd(&cfg_deny, alias_b.to_str().unwrap()),
        "broad deny must still block hard-link alias"
    );
}

#[test]
fn windows_mixed_path_prefix_suppresses_implicit_bare_folding() {
    let tmp = TempDir::new().expect("tempdir");
    let cs_dir = tmp.path().join("cs_first");
    let ci_dir = tmp.path().join("ci_second");
    let ci_empty = tmp.path().join("ci_empty");
    fs::create_dir_all(&cs_dir).expect("cs_dir");
    fs::create_dir_all(&ci_dir).expect("ci_dir");
    fs::create_dir_all(&ci_empty).expect("ci_empty");

    let fsutil_out = Command::new("fsutil.exe")
        .args([
            "file",
            "setCaseSensitiveInfo",
            cs_dir.to_str().unwrap(),
            "enable",
        ])
        .output()
        .expect("invoke fsutil.exe");
    assert!(
        fsutil_out.status.success(),
        "fsutil enable failed: {}",
        String::from_utf8_lossy(&fsutil_out.stderr)
    );
    assert!(!is_dir_verified_case_insensitive(&cs_dir));
    assert!(is_dir_verified_case_insensitive(&ci_dir));
    assert!(is_dir_verified_case_insensitive(&ci_empty));

    let pe_a = cs_dir.join("tool.exe");
    let pe_b = ci_dir.join("Tool.exe");
    write_valid_pe(&pe_a);
    write_valid_pe(&pe_b);

    let mixed_path = format!("{};{}", cs_dir.display(), ci_dir.display());
    let mixed_env = win_env(&mixed_path, tmp.path(), tmp.path());

    // 1) Mixed PATH + bare exact grant `command = "tool"`:
    // `"tool"` resolves to PE A in cs_dir (allowed); `"Tool"` skips cs_dir
    // and lands on PE B in ci_dir, so folding MUST be suppressed!
    let t_exact = tmp.path().join("mixed-exact.toml");
    fs::write(&t_exact, "[[allow-commands]]\ncommand = 'tool'\n").unwrap();
    let c_exact = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", t_exact.to_str().unwrap()]),
        &ci_dir,
        &mixed_env,
        true,
    )
    .unwrap();
    let a_norm =
        normalize_canonical_path(fs::canonicalize(&pe_a).unwrap()).unwrap();
    let auth_a = c_exact
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "tool",
            args: None,
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .expect("exact tool must resolve to PE A");
    assert_eq!(auth_a.executable, a_norm);
    assert!(
        !auth_cmd(&c_exact, "Tool"),
        "mixed CS->CI PATH must suppress exact bare folding to PE B"
    );

    // 2) Mixed PATH + anchored bare regex `command-regex = "^tool$"`:
    let t_re = tmp.path().join("mixed-re.toml");
    fs::write(&t_re, "[[allow-commands]]\ncommand-regex = '^tool$'\n")
        .unwrap();
    let c_re = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", t_re.to_str().unwrap()]),
        &ci_dir,
        &mixed_env,
        true,
    )
    .unwrap();
    assert!(auth_cmd(&c_re, "tool"));
    assert!(
        !auth_cmd(&c_re, "Tool"),
        "mixed CS->CI PATH must suppress bare regex folding to PE B"
    );

    // 3) All-insensitive positive control (`ci_empty;ci_dir`):
    let all_ci_path = format!("{};{}", ci_empty.display(), ci_dir.display());
    let all_ci_env = win_env(&all_ci_path, tmp.path(), tmp.path());
    let c_ci_exact = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", t_exact.to_str().unwrap()]),
        &ci_dir,
        &all_ci_env,
        true,
    )
    .unwrap();
    let c_ci_re = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", t_re.to_str().unwrap()]),
        &ci_dir,
        &all_ci_env,
        true,
    )
    .unwrap();
    assert!(
        auth_cmd(&c_ci_exact, "Tool"),
        "all-insensitive PATH allows bare exact folding"
    );
    assert!(
        auth_cmd(&c_ci_re, "Tool"),
        "all-insensitive PATH allows bare regex folding"
    );
}
