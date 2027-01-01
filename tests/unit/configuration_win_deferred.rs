//! Native Windows qualification tests for deferred confinement paths:
//! directory-syntax rejection, omitted-cwd frozen default revalidation,
//! embedded drive-prefix refusal, frozen allow junctions, deferred deny
//! command/cd evaluation, and repointed pre-existing junction ancestors.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, ColorDepth,
    Configuration, ServeOptions, SpawnAuthorizationRequest,
};
use tempfile::TempDir;

fn write_valid_pe(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    let mut pe = vec![0u8; 68];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    fs::write(path, &pe).expect("write PE");
}

fn parse_opts(argv: &[&str]) -> ServeOptions {
    Cli::try_parse_from(argv)
        .expect("parse CLI")
        .into_serve_options()
}

fn win_env(path_val: &str, tmp: &TempDir) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("Path".to_string(), path_val.to_string());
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

fn create_junction(link: &Path, target: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).expect("mkdir junction parent");
    }
    let out = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .output()
        .expect("mklink /J");
    assert!(
        out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn windows_dir_syntax_embedded_drive_and_omitted_cwd_revalidation() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let existing_dir = repo.join("dir");
    let outside = tmp.path().join("outside");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&existing_dir).expect("existing_dir");
    fs::create_dir_all(&outside).expect("outside");
    fs::create_dir_all(&bin).expect("bin");
    write_valid_pe(&bin.join("tool.exe"));
    write_valid_pe(&repo.join("existing.exe"));

    let env = win_env(bin.to_str().unwrap(), &tmp);

    // B1: Windows backslash directory syntax on missing AND existing command
    //     paths rejected for CLI and TOML; allowed on directory constraints.
    for (idx, bad) in [
        r"target\tool.exe\",
        r"target\tool.exe\.",
        r"target\tool.exe\.\",
        r"existing.exe\",
        r"existing.exe\.",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            Configuration::load_with_context(
                &parse_opts(&["intuitor", "--command-constraint", bad]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "CLI must reject Windows directory syntax: {bad}"
        );
        let t = tmp.path().join(format!("win-dir-{idx}.toml"));
        fs::write(&t, format!("[[allow-commands]]\ncommand = '{bad}'\n"))
            .unwrap();
        assert!(
            Configuration::load_with_context(
                &parse_opts(&["intuitor", "--config", t.to_str().unwrap()]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "TOML must reject Windows directory syntax: {bad}"
        );
    }
    for ok_cd in [r"target\scratch\", r"target\scratch\.", r"dir\", r"dir\."] {
        let cfg = Configuration::load_with_context(
            &parse_opts(&[
                "intuitor",
                "--allow-command",
                "--cd-constraint",
                ok_cd,
            ]),
            &repo,
            &env,
            true,
        )
        .unwrap_or_else(|e| panic!("cd-constraint '{ok_cd}' must load: {e}"));
        let dest = if ok_cd.starts_with("target") {
            let p = repo.join("target").join("scratch");
            fs::create_dir_all(&p).expect("mkdir scratch");
            p
        } else {
            existing_dir.clone()
        };
        assert!(auth_cmd(&cfg, "tool", Some(&dest)));
    }

    // B3: Embedded Windows drive-prefix segments in both existing and absent
    //     parents MUST fail closed for command and cd-constraints.
    for bad in [
        r"dir\D:tool.exe",
        r"missing\D:tool.exe",
        r"dir\D:",
        r"missing\D:",
        r"dir\C:rel.exe",
    ] {
        assert!(
            Configuration::load_with_context(
                &parse_opts(&["intuitor", "--command-constraint", bad]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "embedded drive segment must fail command startup: {bad}"
        );
        assert!(
            Configuration::load_with_context(
                &parse_opts(&[
                    "intuitor",
                    "--allow-command",
                    "--cd-constraint",
                    bad,
                ]),
                &repo,
                &env,
                true,
            )
            .is_err(),
            "embedded drive segment must fail cd startup: {bad}"
        );
    }

    // B2: Omitted cwd MUST revalidate frozen startup dir against deletion and
    //     post-startup NTFS junction redirection.
    let cfg_dot = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--command-constraint",
            "tool",
            "--cd-constraint",
            ".",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("load --cd-constraint .");
    assert!(auth_cmd(&cfg_dot, "tool", None));
    assert!(auth_cmd(&cfg_dot, "tool", Some(&repo)));

    fs::remove_dir_all(&repo).expect("remove repo");
    assert!(
        !auth_cmd(&cfg_dot, "tool", None),
        "deleted startup dir must fail closed for omitted cwd"
    );
    assert!(!auth_cmd(&cfg_dot, "tool", Some(&repo)));

    create_junction(&repo, &outside);
    assert!(
        !auth_cmd(&cfg_dot, "tool", None),
        "junction-redirected startup dir must fail closed for omitted cwd"
    );
    assert!(!auth_cmd(&cfg_dot, "tool", Some(&repo)));
}

#[test]
fn windows_frozen_allow_junctions_and_deferred_deny_command() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    let safe_dir = tmp.path().join("safe");
    let only_here = tmp.path().join("only_here");
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir_all(&repo).expect("repo");
    fs::create_dir_all(&outside).expect("outside");
    fs::create_dir_all(&safe_dir).expect("safe");
    fs::create_dir_all(&only_here).expect("only_here");
    fs::create_dir_all(&elsewhere).expect("elsewhere");

    let outside_app = outside.join("app.exe");
    write_valid_pe(&outside_app);
    let unrelated = safe_dir.join("unrelated.exe");
    write_valid_pe(&unrelated);

    let target_debug = repo.join("target").join("debug");
    let env_path =
        format!("{};{}", safe_dir.display(), target_debug.display());
    let env = win_env(&env_path, &tmp);

    // 1) Frozen allow anchor: unbuilt allow command + allow cd-constraint
    //    MUST refuse post-startup NTFS junctions redirecting outside repo.
    let cfg_frozen_cmd = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--command-constraint",
            r"target\debug\app.exe",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("load unbuilt allow cmd");
    let cfg_frozen_cd = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--cd-constraint",
            r"target\scratch",
        ]),
        &repo,
        &env,
        true,
    )
    .expect("load unbuilt allow cd");

    create_junction(&target_debug, &outside);
    let scratch = repo.join("target").join("scratch");
    create_junction(&scratch, &outside);
    assert!(
        !auth_cmd(&cfg_frozen_cmd, r".\target\debug\app.exe", None),
        "post-startup NTFS junction must not bypass frozen allow command"
    );
    assert!(
        !auth_cmd(&cfg_frozen_cd, "unrelated", Some(&scratch)),
        "post-startup NTFS junction must not bypass frozen allow cd"
    );
    fs::remove_dir(&target_debug).expect("remove target/debug junction");
    fs::remove_dir(&scratch).expect("remove scratch junction");
    fs::remove_dir_all(repo.join("target")).expect("clean target");

    // 2) Deferred [[deny-commands]] path command:
    //    command-only + multi-predicate (with cd-constraints = [only_here]).
    let only_toml = tmp.path().join("deny-cmd-only.toml");
    fs::write(
        &only_toml,
        "[[deny-commands]]\ncommand = 'target\\debug\\danger.exe'\n",
    )
    .unwrap();
    let multi_toml = tmp.path().join("deny-cmd-multi.toml");
    fs::write(
        &multi_toml,
        format!(
            "[[deny-commands]]\ncommand = 'target\\debug\\danger.exe'\n\
             cd-constraints = ['{}']\n",
            only_here.display()
        ),
    )
    .unwrap();

    let cfg_only = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            only_toml.to_str().unwrap(),
        ]),
        &repo,
        &env,
        true,
    )
    .expect("load deferred deny cmd only");
    let cfg_multi = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            multi_toml.to_str().unwrap(),
        ]),
        &repo,
        &env,
        true,
    )
    .expect("load deferred deny cmd multi");

    // Genuine absence: unrelated positive control succeeds.
    assert!(auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));
    assert!(auth_cmd(
        &cfg_multi,
        unrelated.to_str().unwrap(),
        Some(&elsewhere),
    ));

    // Materialize target\debug\danger.exe: direct, hard-link alias, and bare
    // PATH resolution all denied; unrelated still allowed.
    let danger = target_debug.join("danger.exe");
    write_valid_pe(&danger);
    let alias = tmp.path().join("alias.exe");
    fs::hard_link(&danger, &alias).expect("hard link danger");
    assert!(!auth_cmd(&cfg_only, r".\target\debug\danger.exe", None));
    assert!(!auth_cmd(&cfg_only, alias.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_only, "danger", None));
    assert!(auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None));

    // Dangling intermediate NTFS junction (`target\debug -> doomed`, then
    // remove `doomed`): command-only denies all; multi-predicate preserves
    // non-matching `elsewhere` while denying `only_here`.
    fs::remove_file(&alias).expect("rm alias");
    fs::remove_dir_all(&target_debug).expect("rm target/debug");
    let doomed = tmp.path().join("doomed_dir");
    fs::create_dir_all(&doomed).expect("mkdir doomed");
    create_junction(&target_debug, &doomed);
    fs::remove_dir(&doomed).expect("rmdir doomed -> dangling junction");

    assert!(
        !auth_cmd(&cfg_only, unrelated.to_str().unwrap(), None),
        "dangling intermediate junction on command-only deny must fail closed"
    );
    assert!(
        auth_cmd(&cfg_multi, unrelated.to_str().unwrap(), Some(&elsewhere)),
        "multi-predicate deny must preserve non-matching elsewhere"
    );
    assert!(
        !auth_cmd(&cfg_multi, unrelated.to_str().unwrap(), Some(&only_here)),
        "multi-predicate deny must fail closed inside only_here"
    );
}

#[test]
fn windows_deferred_deny_cd_and_repointed_junction_ancestors() {
    let tmp = TempDir::new().expect("tempdir");
    let bin = tmp.path().join("bin");
    fs::create_dir_all(&bin).expect("bin");
    write_valid_pe(&bin.join("sh_tool.exe"));
    write_valid_pe(&bin.join("other_tool.exe"));
    let env = win_env(bin.to_str().unwrap(), &tmp);

    // Part A: Unbuilt [[deny-commands]] cd-constraints (direct, descendant,
    //         junction leaf, dangling intermediate junction, conjunction).
    let repo_a = tmp.path().join("repo_a");
    let ok_dir = tmp.path().join("ok_dir");
    let existing = tmp.path().join("existing");
    let existing_child = existing.join("child");
    fs::create_dir_all(&repo_a).expect("repo_a");
    fs::create_dir_all(&ok_dir).expect("ok_dir");
    fs::create_dir_all(&existing_child).expect("existing/child");

    let cd_toml = tmp.path().join("deny-cd.toml");
    fs::write(
        &cd_toml,
        "[[deny-commands]]\ncommand = 'sh_tool'\n\
         cd-constraints = ['target\\forbidden']\n",
    )
    .unwrap();
    let cfg_cd = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            cd_toml.to_str().unwrap(),
        ]),
        &repo_a,
        &env,
        true,
    )
    .expect("load deferred deny cd");

    // Genuine absence: positive control succeeds.
    assert!(auth_cmd(&cfg_cd, "sh_tool", Some(&ok_dir)));

    // Direct and descendant materialized directory.
    let forb = repo_a.join("target").join("forbidden");
    let forb_sub = forb.join("sub");
    fs::create_dir_all(&forb_sub).expect("mkdir forbidden/sub");
    assert!(!auth_cmd(&cfg_cd, "sh_tool", Some(&forb)));
    assert!(!auth_cmd(&cfg_cd, "sh_tool", Some(&forb_sub)));
    assert!(auth_cmd(&cfg_cd, "other_tool", Some(&forb)));

    // Leaf NTFS junction `target\forbidden -> existing`.
    fs::remove_dir_all(&forb).expect("rm forb");
    create_junction(&forb, &existing);
    assert!(!auth_cmd(&cfg_cd, "sh_tool", Some(&existing)));
    assert!(!auth_cmd(&cfg_cd, "sh_tool", Some(&existing_child)));
    assert!(auth_cmd(&cfg_cd, "other_tool", Some(&existing)));

    // Dangling intermediate NTFS junction `target -> doomed`.
    fs::remove_dir(&forb).expect("rm forb junction");
    fs::remove_dir_all(repo_a.join("target")).expect("rm target");
    let doomed_a = tmp.path().join("doomed_a");
    fs::create_dir_all(&doomed_a).expect("doomed_a");
    create_junction(&repo_a.join("target"), &doomed_a);
    fs::remove_dir(&doomed_a).expect("rmdir doomed_a");
    assert!(!auth_cmd(&cfg_cd, "sh_tool", Some(&ok_dir)));
    assert!(auth_cmd(&cfg_cd, "other_tool", Some(&ok_dir)));

    // Part B: Repointed pre-existing junction ancestor for command (retaining
    //         suffix `debug\danger.exe`, sibling `other.exe` allowed).
    let repo_b = tmp.path().join("repo_b");
    let old_b = tmp.path().join("old_b");
    let new_b = tmp.path().join("new_b");
    fs::create_dir_all(&repo_b).expect("repo_b");
    fs::create_dir_all(&old_b).expect("old_b");
    fs::create_dir_all(&new_b).expect("new_b");
    let target_b = repo_b.join("target");
    create_junction(&target_b, &old_b);

    let repoint_cmd_toml = tmp.path().join("repoint-cmd.toml");
    fs::write(
        &repoint_cmd_toml,
        "[[deny-commands]]\ncommand = 'target\\debug\\danger.exe'\n",
    )
    .unwrap();
    let cfg_rc = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            repoint_cmd_toml.to_str().unwrap(),
        ]),
        &repo_b,
        &env,
        true,
    )
    .expect("load repoint cmd");

    fs::remove_dir(&target_b).expect("unlink old target_b");
    create_junction(&target_b, &new_b);
    let old_danger = old_b.join("debug").join("danger.exe");
    let new_danger = new_b.join("debug").join("danger.exe");
    let new_sibling = new_b.join("debug").join("other.exe");
    write_valid_pe(&old_danger);
    write_valid_pe(&new_danger);
    write_valid_pe(&new_sibling);
    assert!(!auth_cmd(&cfg_rc, old_danger.to_str().unwrap(), None));
    assert!(!auth_cmd(&cfg_rc, new_danger.to_str().unwrap(), None));
    assert!(auth_cmd(&cfg_rc, new_sibling.to_str().unwrap(), None));

    // Part C: Repointed pre-existing junction ancestor for cd-constraints
    //         (retaining suffix `forbidden`, parent & sibling & unblocked cmd
    //         remain allowed).
    let repo_c = tmp.path().join("repo_c");
    let old_c = tmp.path().join("old_c");
    let new_c = tmp.path().join("new_c");
    fs::create_dir_all(&repo_c).expect("repo_c");
    fs::create_dir_all(&old_c).expect("old_c");
    fs::create_dir_all(&new_c).expect("new_c");
    let target_c = repo_c.join("target");
    create_junction(&target_c, &old_c);

    let repoint_cd_toml = tmp.path().join("repoint-cd.toml");
    fs::write(
        &repoint_cd_toml,
        "[[deny-commands]]\ncommand = 'sh_tool'\n\
         cd-constraints = ['target\\forbidden']\n",
    )
    .unwrap();
    let cfg_rd = Configuration::load_with_context(
        &parse_opts(&[
            "intuitor",
            "--allow-command",
            "--allow-cd",
            "--config",
            repoint_cd_toml.to_str().unwrap(),
        ]),
        &repo_c,
        &env,
        true,
    )
    .expect("load repoint cd");

    fs::remove_dir(&target_c).expect("unlink old target_c");
    create_junction(&target_c, &new_c);
    let old_forb_sub = old_c.join("forbidden").join("sub");
    let new_forb_sub = new_c.join("forbidden").join("sub");
    let new_sibling_dir = new_c.join("child");
    fs::create_dir_all(&old_forb_sub).expect("old/forbidden/sub");
    fs::create_dir_all(&new_forb_sub).expect("new/forbidden/sub");
    fs::create_dir_all(&new_sibling_dir).expect("new/child");

    assert!(!auth_cmd(
        &cfg_rd,
        "sh_tool",
        Some(&old_c.join("forbidden"))
    ));
    assert!(!auth_cmd(&cfg_rd, "sh_tool", Some(&old_forb_sub)));
    assert!(!auth_cmd(
        &cfg_rd,
        "sh_tool",
        Some(&new_c.join("forbidden"))
    ));
    assert!(!auth_cmd(&cfg_rd, "sh_tool", Some(&new_forb_sub)));
    assert!(auth_cmd(&cfg_rd, "sh_tool", Some(&new_c)));
    assert!(auth_cmd(&cfg_rd, "sh_tool", Some(&new_sibling_dir)));
    assert!(auth_cmd(
        &cfg_rd,
        "other_tool",
        Some(&new_c.join("forbidden")),
    ));
}
