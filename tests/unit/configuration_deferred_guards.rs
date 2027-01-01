//! Additional unit tests for directory-syntax command rejection, omitted-cwd
//! frozen default revalidation, absolute deferred lifecycle, and Unix
//! linked-parent cwd resolution.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, ColorDepth,
    Configuration, ServeOptions, SpawnAuthorizationRequest,
};
use tempfile::TempDir;

fn parse_options(argv: &[&str]) -> ServeOptions {
    Cli::try_parse_from(argv)
        .expect("parse CLI")
        .into_serve_options()
}

fn make_executable(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    #[cfg(windows)]
    {
        let mut pe = vec![0u8; 68];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        fs::write(path, &pe).expect("write PE");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, "#!/bin/sh\nexit 0\n").expect("write script");
        let mut perms = fs::metadata(path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod");
    }
}

fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

fn base_env(tmp: &TempDir, path_dir: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), path_dir.display().to_string());
    env.insert(
        CONFIGURATION_DIRECTORY_ENVVAR.to_string(),
        tmp.path().join("cfg").display().to_string(),
    );
    env.insert(
        CACHE_DIRECTORY_ENVVAR.to_string(),
        tmp.path().join("cache").display().to_string(),
    );
    env
}

fn auth_cmd(cfg: &Configuration, command: &str, cwd: Option<&Path>) -> bool {
    cfg.confinement
        .authorize(&SpawnAuthorizationRequest {
            command,
            args: None,
            cwd,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .is_ok()
}

#[test]
fn command_directory_syntax_rejected_for_missing_and_existing_while_cd_allows()
{
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&bin).expect("bin");
    make_executable(&bin.join(exe_name("app")));

    let existing_file = repo.join(exe_name("existing_tool"));
    make_executable(&existing_file);
    let existing_dir = repo.join("existing_dir");
    fs::create_dir_all(&existing_dir).expect("existing_dir");

    let env = base_env(&tmp, &bin);

    // 1) Missing AND existing command paths with directory-only syntax MUST be
    //    rejected at startup for CLI --command-constraint, TOML allow, and TOML
    //    deny.
    let tool = exe_name("tool");
    let existing = exe_name("existing_tool");
    let bad_commands = [
        format!("target/{tool}/"),
        format!("target/{tool}/."),
        format!("target/{tool}/./"),
        format!("target/{tool}/.."),
        format!("{existing}/"),
        format!("{existing}/."),
        format!("{existing}/./"),
        ".".to_string(),
        "./.".to_string(),
    ];
    for (idx, bad) in bad_commands.iter().enumerate() {
        let cli_opts =
            parse_options(&["intuitor", "--command-constraint", bad]);
        assert!(
            Configuration::load_with_context(&cli_opts, &repo, &env, true)
                .is_err(),
            "CLI --command-constraint must reject directory syntax: {bad}"
        );

        let allow_toml = tmp.path().join(format!("allow-dir-{idx}.toml"));
        fs::write(
            &allow_toml,
            format!("[[allow-commands]]\ncommand = '{bad}'\n"),
        )
        .expect("write allow toml");
        let allow_opts = parse_options(&[
            "intuitor",
            "--config",
            allow_toml.to_str().unwrap(),
        ]);
        assert!(
            Configuration::load_with_context(&allow_opts, &repo, &env, true)
                .is_err(),
            "TOML allow command must reject directory syntax: {bad}"
        );

        let deny_toml = tmp.path().join(format!("deny-dir-{idx}.toml"));
        fs::write(
            &deny_toml,
            format!("[[deny-commands]]\ncommand = '{bad}'\n"),
        )
        .expect("write deny toml");
        let deny_opts = parse_options(&[
            "intuitor",
            "--allow-command",
            "--config",
            deny_toml.to_str().unwrap(),
        ]);
        assert!(
            Configuration::load_with_context(&deny_opts, &repo, &env, true)
                .is_err(),
            "TOML deny command must reject directory syntax: {bad}"
        );
    }

    // 2) Legitimate trailing separators on directory constraints (`--cd-constraint`
    //    and TOML `cd-constraints`) remain valid for missing and existing dirs,
    //    while still rejecting an existing regular file.
    for ok_cd in [
        "target/scratch/",
        "target/scratch/.",
        "existing_dir/",
        "existing_dir/.",
    ] {
        let opts = parse_options(&[
            "intuitor",
            "--allow-command",
            "--cd-constraint",
            ok_cd,
        ]);
        let cfg = Configuration::load_with_context(&opts, &repo, &env, true)
            .unwrap_or_else(|e| {
                panic!("directory constraint '{ok_cd}' must load: {e}")
            });
        let target_dir = if ok_cd.starts_with("target/") {
            let p = repo.join("target/scratch");
            fs::create_dir_all(&p).expect("mkdir scratch");
            p
        } else {
            existing_dir.clone()
        };
        assert!(auth_cmd(&cfg, "app", Some(&target_dir)));
    }
    for bad_cd in [format!("{existing}/"), format!("{existing}/.")] {
        let opts = parse_options(&[
            "intuitor",
            "--allow-command",
            "--cd-constraint",
            &bad_cd,
        ]);
        assert!(
            Configuration::load_with_context(&opts, &repo, &env, true)
                .is_err(),
            "regular file with trailing dir syntax must fail --cd-constraint: {bad_cd}"
        );
    }
}

#[test]
fn absolute_deferred_command_and_cd_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let startup_dir = tmp.path().join("startup");
    let abs_root = tmp.path().join("abs_project");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&startup_dir).expect("startup");
    fs::create_dir_all(&abs_root).expect("abs_project");
    fs::create_dir_all(&bin).expect("bin");
    make_executable(&bin.join(exe_name("helper")));

    let abs_exe = abs_root.join("target").join("debug").join(exe_name("app"));
    let abs_cd = abs_root.join("work").join("scratch");
    let env = base_env(&tmp, &bin);

    let opts = parse_options(&[
        "intuitor",
        "--command-constraint",
        abs_exe.to_str().unwrap(),
        "--cd-constraint",
        abs_cd.to_str().unwrap(),
    ]);
    let cfg =
        Configuration::load_with_context(&opts, &startup_dir, &env, true)
            .expect("absolute unbuilt command and cd must load");

    // Pre-build: both absent -> fail closed.
    assert!(!auth_cmd(&cfg, abs_exe.to_str().unwrap(), Some(&abs_cd)));

    // Create cd only -> command still absent -> fail closed.
    fs::create_dir_all(&abs_cd).expect("mkdir abs_cd");
    assert!(!auth_cmd(&cfg, abs_exe.to_str().unwrap(), Some(&abs_cd)));

    // Build executable -> authorized in abs_cd, refused in startup_dir.
    make_executable(&abs_exe);
    assert!(auth_cmd(&cfg, abs_exe.to_str().unwrap(), Some(&abs_cd)));
    assert!(!auth_cmd(
        &cfg,
        abs_exe.to_str().unwrap(),
        Some(&startup_dir)
    ));

    // Remove executable -> fails closed; rebuild -> authorized again.
    fs::remove_file(&abs_exe).expect("rm abs_exe");
    assert!(!auth_cmd(&cfg, abs_exe.to_str().unwrap(), Some(&abs_cd)));
    make_executable(&abs_exe);
    assert!(auth_cmd(&cfg, abs_exe.to_str().unwrap(), Some(&abs_cd)));
}

#[cfg(unix)]
#[test]
fn omitted_cwd_revalidates_frozen_default_and_unix_linked_parent_cwd() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    let outside_sub = outside.join("sub");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&outside_sub).expect("outside/sub");
    fs::create_dir_all(&bin).expect("bin");
    make_executable(&bin.join("tool"));

    let env = base_env(&tmp, &bin);

    // 1) Omitted cwd MUST revalidate frozen startup directory against deletion
    //    and post-startup symlink redirection.
    let opts = parse_options(&[
        "intuitor",
        "--command-constraint",
        "tool",
        "--cd-constraint",
        ".",
    ]);
    let cfg = Configuration::load_with_context(&opts, &repo, &env, true)
        .expect("load --cd-constraint .");
    assert!(auth_cmd(&cfg, "tool", None), "stable startup dir succeeds");
    assert!(
        auth_cmd(&cfg, "tool", Some(&repo)),
        "stable explicit repo succeeds"
    );

    // Remove startup directory -> omitted AND explicit cwd MUST fail closed.
    fs::remove_dir(&repo).expect("rmdir repo");
    assert!(
        !auth_cmd(&cfg, "tool", None),
        "deleted startup dir must fail closed for omitted cwd"
    );
    assert!(
        !auth_cmd(&cfg, "tool", Some(&repo)),
        "deleted startup dir must fail closed for explicit cwd"
    );

    // Replace startup directory with symlink to outside -> omitted AND
    // explicit cwd MUST BOTH fail closed.
    std::os::unix::fs::symlink(&outside, &repo)
        .expect("symlink repo->outside");
    assert!(
        !auth_cmd(&cfg, "tool", None),
        "redirected startup dir must fail closed for omitted cwd"
    );
    assert!(
        !auth_cmd(&cfg, "tool", Some(&repo)),
        "redirected startup dir must fail closed for explicit cwd"
    );

    // Restore real startup directory -> stable positive control succeeds again.
    fs::remove_file(&repo).expect("unlink repo symlink");
    fs::create_dir_all(&repo).expect("recreate repo");
    assert!(auth_cmd(&cfg, "tool", None));

    // 2) Unix linked-parent cwd: `link -> outside/sub`; `--cd-constraint link/..`
    //    and deferred `--cd-constraint link/../deferred_dir` resolve under
    //    `outside` (NOT `repo`).
    let link = repo.join("link");
    std::os::unix::fs::symlink(&outside_sub, &link).expect("symlink link");

    let cfg_cd_parent = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--command-constraint",
            "tool",
            "--cd-constraint",
            "link/..",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("unix linked-parent cd");
    assert!(auth_cmd(&cfg_cd_parent, "tool", Some(&outside)));
    assert!(!auth_cmd(&cfg_cd_parent, "tool", Some(&repo)));

    let outside_deferred = outside.join("deferred_dir");
    let repo_deferred = repo.join("deferred_dir");
    fs::create_dir_all(&repo_deferred).expect("mkdir repo/deferred_dir");
    let cfg_cd_deferred = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--command-constraint",
            "tool",
            "--cd-constraint",
            "link/../deferred_dir",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("unix linked-parent deferred cd");
    assert!(!auth_cmd(&cfg_cd_deferred, "tool", Some(&repo_deferred)));
    assert!(!auth_cmd(&cfg_cd_deferred, "tool", Some(&outside_deferred)));
    fs::create_dir_all(&outside_deferred).expect("mkdir outside/deferred_dir");
    assert!(auth_cmd(&cfg_cd_deferred, "tool", Some(&outside_deferred)));
}
