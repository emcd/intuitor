//! Unit tests for deferred confinement paths, forward startup traversal
//! validation, repeatable `--command-constraint`, removed legacy command
//! selectors, and deferred fail-safe `[[deny-commands]]` resolution.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use intuitor::configuration::confinement_win::normalize_canonical_path;
use intuitor::configuration::{
    Cli, ColorDepth, Configuration, ServeOptions, SpawnAuthorizationRequest,
};
use tempfile::TempDir;

fn parse_options(args: &[&str]) -> ServeOptions {
    Cli::try_parse_from(args)
        .expect("cli parse")
        .into_serve_options()
}

fn exe_path(dir: &Path, name: &str) -> PathBuf {
    if cfg!(windows) {
        dir.join(format!("{name}.exe"))
    } else {
        dir.join(name)
    }
}

fn make_executable(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    #[cfg(windows)]
    {
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        fs::write(path, buf).expect("write pe");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, "#!/bin/sh\nexit 0\n").expect("write exec");
        let mut perms = fs::metadata(path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod");
    }
}

fn base_env(
    path_dir: &Path,
    cache: &Path,
    cfg: &Path,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PATH".to_string(), path_dir.display().to_string());
    env.insert(
        "INTUITOR_CACHE_DIRECTORY".to_string(),
        cache.display().to_string(),
    );
    env.insert(
        "INTUITOR_CONFIGURATION_DIRECTORY".to_string(),
        cfg.display().to_string(),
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
fn unbuilt_relative_command_and_cli_constraint_lifecycle_and_isolation() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let other = tmp.path().join("other");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&other).expect("mkdir other");
    fs::create_dir_all(&bin).expect("mkdir bin");

    let rel_cmd = if cfg!(windows) {
        "target/debug/my-tui.exe"
    } else {
        "target/debug/my-tui"
    };
    let dot_rel = format!("./{rel_cmd}");
    let other_bin = other.join(rel_cmd);
    make_executable(&other_bin);

    let toml_path = tmp.path().join("policy.toml");
    fs::write(
        &toml_path,
        format!("[[allow-commands]]\ncommand = '{rel_cmd}'\n"),
    )
    .expect("write toml");
    let env = base_env(&bin, tmp.path(), tmp.path());

    let cfg_toml = Configuration::load_with_context(
        &parse_options(&["intuitor", "--config", toml_path.to_str().unwrap()]),
        &repo,
        &env,
        true,
    )
    .expect("TOML unbuilt relative command must start cleanly");
    let cfg_cli = Configuration::load_with_context(
        &parse_options(&["intuitor", "--command-constraint", rel_cmd]),
        &repo,
        &env,
        true,
    )
    .expect("CLI unbuilt --command-constraint must start cleanly");

    for cfg in [&cfg_toml, &cfg_cli] {
        // Before build: fails closed.
        assert!(!auth_cmd(cfg, &dot_rel, None));
        // Same-suffix binary in another checkout: fails closed.
        assert!(!auth_cmd(cfg, other_bin.to_str().unwrap(), None));
    }

    // Build target binary inside checkout -> succeeds.
    let built = repo.join(rel_cmd);
    make_executable(&built);
    for cfg in [&cfg_toml, &cfg_cli] {
        assert!(auth_cmd(cfg, &dot_rel, None));
        assert!(auth_cmd(cfg, rel_cmd, None));
        assert!(!auth_cmd(cfg, other_bin.to_str().unwrap(), None));
    }

    // Remove built binary (`cargo clean`) -> fails closed again.
    fs::remove_file(&built).expect("remove built");
    for cfg in [&cfg_toml, &cfg_cli] {
        assert!(!auth_cmd(cfg, &dot_rel, None));
    }

    // On Unix, replacing the missing target with a symlink pointing outside
    // the checkout MUST fail closed because allow anchors stay frozen.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&other_bin, &built).expect("symlink");
        for cfg in [&cfg_toml, &cfg_cli] {
            assert!(
                !auth_cmd(cfg, &dot_rel, None),
                "post-startup symlink outside checkout must fail closed"
            );
        }
        fs::remove_file(&built).expect("remove symlink");
    }

    // Rebuild real binary -> succeeds again.
    make_executable(&built);
    for cfg in [&cfg_toml, &cfg_cli] {
        assert!(auth_cmd(cfg, &dot_rel, None));
    }
}

#[test]
fn repeatable_command_constraint_and_removed_selector_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&repo).expect("mkdir repo");
    fs::create_dir_all(&bin).expect("mkdir bin");
    make_executable(&exe_path(&bin, "cargo"));
    make_executable(&exe_path(&repo, "cargo"));

    let rel_cmd = if cfg!(windows) {
        "target/debug/my-tui.exe"
    } else {
        "target/debug/my-tui"
    };
    let env = base_env(&bin, tmp.path(), tmp.path());

    // Repeatable `--command-constraint` mixes bare and path literals.
    let opts = parse_options(&[
        "intuitor",
        "--command-constraint",
        "cargo",
        "--command-constraint",
        rel_cmd,
        "--allow-arguments",
    ]);
    let cfg = Configuration::load_with_context(&opts, &repo, &env, true)
        .expect("mixed repeatable --command-constraint loads");
    let auth_cargo = cfg
        .confinement
        .authorize(&SpawnAuthorizationRequest {
            command: "cargo",
            args: None,
            cwd: None,
            env: None,
            color_depth: ColorDepth::Truecolor,
            term: None,
        })
        .expect("bare cargo authorized");
    assert_eq!(
        auth_cargo.executable,
        normalize_canonical_path(
            fs::canonicalize(exe_path(&bin, "cargo")).unwrap()
        )
        .unwrap()
    );
    // `./cargo` must NOT match bare `--command-constraint cargo`.
    let local_cargo = if cfg!(windows) {
        "./cargo.exe"
    } else {
        "./cargo"
    };
    assert!(!auth_cmd(&cfg, local_cargo, None));

    // Once built, the path literal matches too.
    make_executable(&repo.join(rel_cmd));
    assert!(auth_cmd(&cfg, rel_cmd, None));

    // Removed CLI flags MUST fail parsing cleanly via clap.
    for bad_cli in [
        vec!["intuitor", "--command-regex", "^cargo$"],
        vec!["intuitor", "--command-path-regex", "^/bin/sh$"],
    ] {
        assert!(
            Cli::try_parse_from(&bad_cli).is_err(),
            "removed CLI flag must be rejected: {bad_cli:?}"
        );
    }

    // Removed TOML keys MUST fail strict parsing both standalone AND alongside
    // a valid `command` key on both allow and deny tables.
    for (idx, body) in [
        "[[allow-commands]]\ncommand-path = './a'\n",
        "[[allow-commands]]\ncommand = 'cargo'\ncommand-path = './a'\n",
        "[[allow-commands]]\ncommand-regex = '^cargo$'\n",
        "[[allow-commands]]\ncommand = 'cargo'\ncommand-regex = '^cargo$'\n",
        "[[allow-commands]]\ncommand-path-regex = '^/a$'\n",
        "[[allow-commands]]\ncommand = 'cargo'\ncommand-path-regex = '^/a$'\n",
        "[[deny-commands]]\ncommand = 'cargo'\ncommand-path = './a'\n",
        "[[deny-commands]]\ncommand = 'cargo'\ncommand-regex = '^cargo$'\n",
        "[[deny-commands]]\ncommand = 'cargo'\ncommand-path-regex = '^/a$'\n",
    ]
    .iter()
    .enumerate()
    {
        let p = tmp.path().join(format!("bad-{idx}.toml"));
        fs::write(&p, body).expect("write bad toml");
        let o = parse_options(&["intuitor", "--config", p.to_str().unwrap()]);
        assert!(
            Configuration::load_with_context(&o, &repo, &env, true).is_err(),
            "removed TOML key must be rejected: {body}"
        );
    }
}

#[test]
fn forward_traversal_rejects_missing_dotdot_non_dir_and_dangling_links() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let sibling = tmp.path().join("sibling");
    let bin = repo.join("bin");
    fs::create_dir_all(&bin).expect("mkdir bin");
    fs::create_dir_all(&sibling).expect("mkdir sibling");
    let existing_app = exe_path(&bin, "app");
    make_executable(&existing_app);
    let regular_file = repo.join("Cargo.toml");
    fs::write(&regular_file, "[package]\n").expect("write file");

    let env = base_env(&bin, tmp.path(), tmp.path());
    let app_name = if cfg!(windows) { "app.exe" } else { "app" };

    // (a) `nonexistent/../bin/app` MUST fail even though `bin/app` exists!
    // (b) `Cargo.toml/../bin/app`, `Cargo.toml/app`, `Cargo.toml/`, `Cargo.toml/.`
    //     MUST all fail because `Cargo.toml` is a regular file!
    for bad_cmd in [
        format!("nonexistent/../bin/{app_name}"),
        format!("nonexistent/../missing/{app_name}"),
        format!("Cargo.toml/../bin/{app_name}"),
        format!("Cargo.toml/{app_name}"),
        "Cargo.toml/".to_string(),
        "Cargo.toml/.".to_string(),
    ] {
        let opts =
            parse_options(&["intuitor", "--command-constraint", &bad_cmd]);
        assert!(
            Configuration::load_with_context(&opts, &repo, &env, true)
                .is_err(),
            "invalid command path must fail startup: {bad_cmd}"
        );
    }

    // Same invalid traversal and existing regular file checks for --cd-constraint.
    for bad_cd in [
        "nonexistent/../bin",
        "Cargo.toml/../bin",
        "Cargo.toml/sub",
        "Cargo.toml",
    ] {
        let opts = parse_options(&[
            "intuitor",
            "--allow-command",
            "--cd-constraint",
            bad_cd,
        ]);
        assert!(
            Configuration::load_with_context(&opts, &repo, &env, true)
                .is_err(),
            "invalid --cd-constraint must fail startup: {bad_cd}"
        );
    }

    // Valid existing-parent traversal `../sibling/target/debug/app` succeeds!
    let valid_rel = format!("../sibling/target/debug/{app_name}");
    let opts_ok =
        parse_options(&["intuitor", "--command-constraint", &valid_rel]);
    let cfg_ok = Configuration::load_with_context(&opts_ok, &repo, &env, true)
        .expect("valid existing-parent traversal must succeed");
    assert!(!auth_cmd(&cfg_ok, &valid_rel, None));
    let built_sib = sibling.join("target/debug").join(app_name);
    make_executable(&built_sib);
    assert!(auth_cmd(&cfg_ok, &valid_rel, None));

    // Unbuilt allow `--cd-constraint target/scratch` starts cleanly, refuses
    // until created, and stays frozen against outside symlinks.
    let cd_opts = parse_options(&[
        "intuitor",
        "--allow-command",
        "--cd-constraint",
        "target/scratch",
    ]);
    let cfg_cd = Configuration::load_with_context(&cd_opts, &repo, &env, true)
        .expect("unbuilt --cd-constraint must start cleanly");
    let scratch = repo.join("target/scratch");
    assert!(!auth_cmd(&cfg_cd, "app", Some(&scratch)));
    fs::create_dir_all(&scratch).expect("mkdir scratch");
    assert!(auth_cmd(&cfg_cd, "app", Some(&scratch)));

    #[cfg(unix)]
    {
        fs::remove_dir(&scratch).expect("rmdir scratch");
        std::os::unix::fs::symlink(&sibling, &scratch)
            .expect("symlink scratch");
        assert!(
            !auth_cmd(&cfg_cd, "app", Some(&scratch)),
            "post-startup symlink at allow cd-constraint must fail closed"
        );

        // Dangling leaf and dangling ancestor symlinks MUST fail startup for
        // both command and cd-constraints.
        let dangling_leaf = repo.join("dangling_leaf");
        let dangling_dir = repo.join("dangling_dir");
        std::os::unix::fs::symlink(repo.join("nope"), &dangling_leaf)
            .expect("dangling leaf");
        std::os::unix::fs::symlink(repo.join("nope_dir"), &dangling_dir)
            .expect("dangling dir");
        for bad in ["./dangling_leaf", "dangling_dir/app"] {
            let o = parse_options(&["intuitor", "--command-constraint", bad]);
            assert!(
                Configuration::load_with_context(&o, &repo, &env, true)
                    .is_err(),
                "dangling command link must fail startup: {bad}"
            );
            let o_cd = parse_options(&[
                "intuitor",
                "--allow-command",
                "--cd-constraint",
                bad,
            ]);
            assert!(
                Configuration::load_with_context(&o_cd, &repo, &env, true)
                    .is_err(),
                "dangling cd-constraint link must fail startup: {bad}"
            );
        }

        // Native Unix symlink-parent traversal: `link -> other/sub`, with
        // distinct `other/tool` vs `repo/tool`. Must resolve to `other/tool`.
        let other = tmp.path().join("other");
        let other_sub = other.join("sub");
        fs::create_dir_all(&other_sub).expect("mkdir other/sub");
        let link = repo.join("link");
        std::os::unix::fs::symlink(&other_sub, &link).expect("symlink link");
        let other_tool = other.join("tool");
        let repo_tool = repo.join("tool");
        make_executable(&repo_tool);
        // Test with missing `other/tool` at startup, then create `other/tool`.
        let o_link = parse_options(&[
            "intuitor",
            "--command-constraint",
            "link/../tool",
        ]);
        let c_link =
            Configuration::load_with_context(&o_link, &repo, &env, true)
                .expect("unix symlink parent traversal");
        assert!(
            !auth_cmd(&c_link, repo_tool.to_str().unwrap(), None),
            "Unix link/../tool must NOT authorize repo/tool"
        );
        make_executable(&other_tool);
        assert!(
            auth_cmd(&c_link, other_tool.to_str().unwrap(), None),
            "Unix link/../tool must authorize symlink-target parent other/tool"
        );
    }
}

#[cfg(unix)]
#[test]
fn deferred_deny_command_direct_alias_bare_path_and_indeterminate_controls() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let safe_dir = tmp.path().join("safe");
    let only_here = tmp.path().join("only_here");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&safe_dir).expect("safe");
    fs::create_dir_all(&only_here).expect("only_here");
    fs::create_dir_all(&elsewhere).expect("elsewhere");

    let unrelated = safe_dir.join("unrelated");
    make_executable(&unrelated);

    // Put repo/target/debug on baseline PATH even before it exists!
    let target_debug = repo.join("target/debug");
    let path_val =
        format!("{}:{}", safe_dir.display(), target_debug.display());
    let env = base_env(Path::new(&path_val), tmp.path(), tmp.path());

    // Command-only deny rule on unbuilt `target/debug/danger`.
    let toml_cmd_only = tmp.path().join("deny-cmd-only.toml");
    fs::write(
        &toml_cmd_only,
        "[[deny-commands]]\ncommand = 'target/debug/danger'\n",
    )
    .expect("write");
    let cfg_only = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            toml_cmd_only.to_str().unwrap(),
        ]),
        &repo,
        &env,
        true,
    )
    .expect("unbuilt deny command starts");

    // Multi-predicate deny rule (`command` + `cd-constraints = [only_here]`).
    let toml_multi = tmp.path().join("deny-multi.toml");
    fs::write(
        &toml_multi,
        format!(
            "[[deny-commands]]\n\
             command = 'target/debug/danger'\n\
             cd-constraints = ['{}']\n",
            only_here.display()
        ),
    )
    .expect("write");
    let cfg_multi = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            toml_multi.to_str().unwrap(),
        ]),
        &repo,
        &env,
        true,
    )
    .expect("multi-predicate unbuilt deny starts");

    // 1) Genuinely absent -> positive allow control passes.
    assert!(auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));
    assert!(auth_cmd(&cfg_only, "unrelated", None));

    // 2) Materialize `target/debug/danger` -> direct, symlink alias, and bare
    //    PATH resolution are all denied; unrelated still passes.
    let danger = target_debug.join("danger");
    make_executable(&danger);
    let alias = safe_dir.join("danger_alias");
    std::os::unix::fs::symlink(&danger, &alias).expect("alias symlink");
    assert!(!auth_cmd(&cfg_only, danger.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_only, "./target/debug/danger", None));
    assert!(!auth_cmd(&cfg_only, alias.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_only, "danger", None));
    assert!(auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));

    // 3) Leaf symlink `target/debug/danger -> unrelated` denies `unrelated`.
    fs::remove_file(&danger).expect("rm danger");
    std::os::unix::fs::symlink(&unrelated, &danger).expect("leaf symlink");
    assert!(!auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_only, "unrelated", None));

    // 4) Dangling leaf link -> indeterminate:
    //    - command-only deny MUST deny ALL requests (including unrelated)
    //    - multi-predicate deny allows outside `only_here`, denies inside!
    fs::remove_file(&danger).expect("rm leaf symlink");
    std::os::unix::fs::symlink(repo.join("ghost"), &danger)
        .expect("dangling leaf");
    assert!(!auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));
    assert!(auth_cmd(
        &cfg_multi,
        unrelated.to_str().unwrap(),
        Some(&elsewhere)
    ));
    assert!(!auth_cmd(
        &cfg_multi,
        unrelated.to_str().unwrap(),
        Some(&only_here)
    ));

    // 5) Dangling INTERMEDIATE ancestor (`target/debug` is a dangling symlink):
    //    prefix-verified probe MUST detect indeterminate rather than treating
    //    whole-path `symlink_metadata` NotFound as genuinely absent!
    fs::remove_file(&danger).expect("rm leaf");
    fs::remove_dir(&target_debug).expect("rmdir debug");
    std::os::unix::fs::symlink(repo.join("ghost_dir"), &target_debug)
        .expect("dangling intermediate");
    assert!(!auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));
    assert!(auth_cmd(
        &cfg_multi,
        unrelated.to_str().unwrap(),
        Some(&elsewhere)
    ));
    assert!(!auth_cmd(
        &cfg_multi,
        unrelated.to_str().unwrap(),
        Some(&only_here)
    ));
}

#[cfg(unix)]
#[test]
fn deferred_deny_cd_constraints_and_repointed_linked_ancestor_controls() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    let ok_dir = tmp.path().join("ok");
    let existing = tmp.path().join("existing");
    let existing_child = existing.join("child");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&bin).expect("bin");
    fs::create_dir_all(&ok_dir).expect("ok");
    fs::create_dir_all(&existing_child).expect("existing/child");
    make_executable(&bin.join("sh"));
    make_executable(&bin.join("other"));

    let env = base_env(&bin, tmp.path(), tmp.path());

    // Part A: unbuilt `cd-constraints = ["target/forbidden"]` for `command = "sh"`.
    let toml_cd = tmp.path().join("deny-cd.toml");
    fs::write(
        &toml_cd,
        "[[deny-commands]]\n\
         command = 'sh'\n\
         cd-constraints = ['target/forbidden']\n",
    )
    .expect("write");
    let cfg_cd = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            toml_cd.to_str().unwrap(),
        ]),
        &repo,
        &env,
        true,
    )
    .expect("unbuilt deny cd starts");

    // Genuinely absent -> positive control passes.
    assert!(auth_cmd(&cfg_cd, "sh", Some(&ok_dir)));

    // Direct target + descendant denied for `sh`, allowed for `other`.
    let forbidden = repo.join("target/forbidden");
    let forbidden_sub = forbidden.join("sub");
    fs::create_dir_all(&forbidden_sub).expect("mkdir sub");
    assert!(!auth_cmd(&cfg_cd, "sh", Some(&forbidden)));
    assert!(!auth_cmd(&cfg_cd, "sh", Some(&forbidden_sub)));
    assert!(auth_cmd(&cfg_cd, "other", Some(&forbidden_sub)));

    // Leaf symlink `target/forbidden -> existing` denies `sh` in `existing`
    // and `existing/child`, preserves conjunction for `other`.
    fs::remove_dir_all(&forbidden).expect("rm forbidden");
    std::os::unix::fs::symlink(&existing, &forbidden).expect("leaf symlink");
    assert!(!auth_cmd(&cfg_cd, "sh", Some(&existing)));
    assert!(!auth_cmd(&cfg_cd, "sh", Some(&existing_child)));
    assert!(auth_cmd(&cfg_cd, "other", Some(&existing)));

    // Dangling intermediate ancestor `target` -> denies `sh` in `ok_dir`,
    // still allows `other` in `ok_dir` (conjunction).
    fs::remove_file(&forbidden).expect("rm link");
    fs::remove_dir(repo.join("target")).expect("rmdir target");
    std::os::unix::fs::symlink(repo.join("ghost"), repo.join("target"))
        .expect("dangling target");
    assert!(!auth_cmd(&cfg_cd, "sh", Some(&ok_dir)));
    assert!(auth_cmd(&cfg_cd, "other", Some(&ok_dir)));

    // Part B: Repointed pre-existing linked ancestor (`target -> old` at
    // startup, suffix absent; then repointed `target -> new_dir`).
    let repo2 = tmp.path().join("repo2");
    let old_dir = tmp.path().join("old");
    let new_dir = tmp.path().join("new_dir");
    fs::create_dir_all(&repo2).expect("repo2");
    fs::create_dir_all(&old_dir).expect("old");
    fs::create_dir_all(&new_dir).expect("new");
    let link_target = repo2.join("target");
    std::os::unix::fs::symlink(&old_dir, &link_target).expect("link old");

    // (B1) Command fixture: `target/debug/danger` anchors to `old/debug/danger`.
    let toml_b1 = tmp.path().join("repoint-cmd.toml");
    fs::write(
        &toml_b1,
        "[[deny-commands]]\ncommand = 'target/debug/danger'\n",
    )
    .expect("write b1");
    let cfg_b1 = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            toml_b1.to_str().unwrap(),
        ]),
        &repo2,
        &env,
        true,
    )
    .expect("repoint cmd starts");

    // (B2) Directory fixture: `target/forbidden` anchors to `old/forbidden`.
    let toml_b2 = tmp.path().join("repoint-cd.toml");
    fs::write(
        &toml_b2,
        "[[deny-commands]]\n\
         command = 'sh'\n\
         cd-constraints = ['target/forbidden']\n",
    )
    .expect("write b2");
    let cfg_b2 = Configuration::load_with_context(
        &parse_options(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            toml_b2.to_str().unwrap(),
        ]),
        &repo2,
        &env,
        true,
    )
    .expect("repoint cd starts");

    // Repoint `repo2/target` from `old` to `new_dir`!
    fs::remove_file(&link_target).expect("rm old link");
    std::os::unix::fs::symlink(&new_dir, &link_target).expect("link new");

    // Populate (B1) targets + sibling.
    let old_danger = old_dir.join("debug/danger");
    let new_danger = new_dir.join("debug/danger");
    let new_other = new_dir.join("debug/other");
    make_executable(&old_danger);
    make_executable(&new_danger);
    make_executable(&new_other);
    assert!(!auth_cmd(&cfg_b1, old_danger.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_b1, new_danger.to_str().unwrap(), None));
    assert!(
        auth_cmd(&cfg_b1, new_other.to_str().unwrap(), None),
        "sibling new/debug/other must remain allowed"
    );

    // Populate (B2) targets + parent + sibling.
    let old_forb = old_dir.join("forbidden");
    let old_forb_sub = old_forb.join("sub");
    let new_forb = new_dir.join("forbidden");
    let new_forb_sub = new_forb.join("sub");
    let new_sibling = new_dir.join("child");
    fs::create_dir_all(&old_forb_sub).expect("old forb sub");
    fs::create_dir_all(&new_forb_sub).expect("new forb sub");
    fs::create_dir_all(&new_sibling).expect("new child");

    assert!(!auth_cmd(&cfg_b2, "sh", Some(&old_forb)));
    assert!(!auth_cmd(&cfg_b2, "sh", Some(&old_forb_sub)));
    assert!(!auth_cmd(&cfg_b2, "sh", Some(&new_forb)));
    assert!(!auth_cmd(&cfg_b2, "sh", Some(&new_forb_sub)));
    // Parent `new_dir` and sibling `new_dir/child` MUST remain allowed!
    assert!(
        auth_cmd(&cfg_b2, "sh", Some(&new_dir)),
        "parent new_dir must not be over-broadly denied"
    );
    assert!(
        auth_cmd(&cfg_b2, "sh", Some(&new_sibling)),
        "sibling new_dir/child must not be over-broadly denied"
    );
    // Unblocked command `other` in `new_dir/forbidden` still succeeds!
    assert!(auth_cmd(&cfg_b2, "other", Some(&new_forb)));
}
