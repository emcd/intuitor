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

    // Isolated allow-only exact path `command` for dir_a\tool.exe:
    // - exact and case-variant in verified CI dir_a succeed,
    // - different-directory hard link dir_b\alias.exe MUST be refused,
    // - same-directory different-name hard link dir_a\other.exe refused.
    let allow_toml = tmp.path().join("allow-hl.toml");
    fs::write(
        &allow_toml,
        format!("[[allow-commands]]\ncommand = '{}'\n", tool_a.display()),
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
        "different-directory hard link must NOT bypass allow path command"
    );
    assert!(
        !auth_cmd(&cfg_allow, other_a.to_str().unwrap()),
        "different-name hard link must NOT bypass allow path command"
    );

    // Broad deny preserves FileId coverage against hard-link aliases.
    let deny_toml = tmp.path().join("deny-hl.toml");
    fs::write(
        &deny_toml,
        format!("[[deny-commands]]\ncommand = '{}'\n", tool_a.display()),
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

    // 2) All-insensitive positive control (`ci_empty;ci_dir`):
    let all_ci_path = format!("{};{}", ci_empty.display(), ci_dir.display());
    let all_ci_env = win_env(&all_ci_path, tmp.path(), tmp.path());
    let c_ci_exact = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--config", t_exact.to_str().unwrap()]),
        &ci_dir,
        &all_ci_env,
        true,
    )
    .unwrap();
    assert!(
        auth_cmd(&c_ci_exact, "Tool"),
        "all-insensitive PATH allows bare exact folding"
    );
}

#[test]
fn windows_native_junction_parent_traversal_dangling_and_root_relative() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    let outside_sub = outside.join("sub");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&outside_sub).expect("outside/sub");

    let repo_tool = repo.join("tool.exe");
    let outside_tool = outside.join("tool.exe");
    write_valid_pe(&outside_tool);
    let env = win_env(repo.to_str().unwrap(), tmp.path(), tmp.path());

    // Create an NTFS directory junction `repo\link -> outside\sub`.
    let link = repo.join("link");
    let mklink = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            outside_sub.to_str().unwrap(),
        ])
        .output()
        .expect("mklink /J");
    assert!(
        mklink.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink.stderr)
    );

    // 1) Native Win32 `link\..\tool.exe` (with `repo\tool.exe` missing at
    //    startup and `outside\tool.exe` existing!) MUST resolve to
    //    `repo\tool.exe`, NEVER jumping to `outside\tool.exe`!
    let cfg_link = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--command-constraint",
            r"link\..\tool.exe",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("native Windows junction parent traversal loads");
    assert!(
        !auth_cmd(&cfg_link, outside_tool.to_str().unwrap()),
        "Windows link\\..\\tool.exe must NOT authorize outside\\tool.exe"
    );
    write_valid_pe(&repo_tool);
    assert!(
        auth_cmd(&cfg_link, repo_tool.to_str().unwrap()),
        "Windows link\\..\\tool.exe must authorize repo\\tool.exe"
    );

    // Same native parent check for `--cd-constraint link\..`.
    let cfg_cd = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--cd-constraint",
            r"link\..",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("native Windows cd junction parent loads");
    assert!(
        cfg_cd
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: repo_tool.to_str().unwrap(),
                args: None,
                cwd: Some(&repo),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_ok()
    );
    assert!(
        cfg_cd
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: outside_tool.to_str().unwrap(),
                args: None,
                cwd: Some(&outside),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // 2) Root-relative Windows paths (`\dir\tool.exe`, `/dir/tool.exe`, `\dir`)
    //    MUST fail closed at startup and runtime!
    for bad in [r"\dir\tool.exe", "/dir/tool.exe"] {
        assert!(
            Configuration::load_with_context(
                &parse_opts(&["intuitor", "--command-constraint", bad]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "root-relative command must fail startup: {bad}"
        );
    }
    for bad_cd in [r"\dir", "/dir"] {
        assert!(
            Configuration::load_with_context(
                &parse_opts(&[
                    "intuitor",
                    "--allow-command",
                    "--cd-constraint",
                    bad_cd,
                ]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "root-relative --cd-constraint must fail startup: {bad_cd}"
        );
    }
    let cfg_broad = Configuration::load_with_context(
        &parse_opts(&["intuitor", "--allow-command", "--allow-cd"]),
        &repo,
        &env,
        true,
    )
    .unwrap();
    assert!(!auth_cmd(&cfg_broad, r"\Windows\System32\cmd.exe"));
    assert!(
        cfg_broad
            .confinement
            .authorize(&SpawnAuthorizationRequest {
                command: repo_tool.to_str().unwrap(),
                args: None,
                cwd: Some(Path::new(r"\Windows")),
                env: None,
                color_depth: ColorDepth::Truecolor,
                term: None,
            })
            .is_err()
    );

    // 3) Dangling NTFS junction at leaf and ancestor MUST fail startup!
    let doomed = tmp.path().join("doomed");
    fs::create_dir_all(&doomed).expect("doomed");
    let dangling_j = repo.join("dangling_j");
    let mk_dangling = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            dangling_j.to_str().unwrap(),
            doomed.to_str().unwrap(),
        ])
        .output()
        .expect("mklink dangling /J");
    assert!(mk_dangling.status.success());
    fs::remove_dir(&doomed).expect("remove junction target");
    for bad in [r"dangling_j\tool.exe", r".\dangling_j"] {
        assert!(
            Configuration::load_with_context(
                &parse_opts(&["intuitor", "--command-constraint", bad]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "dangling junction must fail startup: {bad}"
        );
    }
    assert!(
        Configuration::load_with_context(
            &parse_opts(&[
                "intuitor",
                "--allow-command",
                "--cd-constraint",
                r"dangling_j\sub",
            ]),
            &repo,
            &env,
            true,
        )
        .is_err(),
        "dangling junction ancestor must fail --cd-constraint startup"
    );
}
