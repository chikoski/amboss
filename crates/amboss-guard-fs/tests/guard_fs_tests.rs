use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use amboss_guard_fs::fs_impl::GuardFs;
use amboss_guard_fs::types::{
    DirEntryKind, EditReplacement, ErrorKind, FindOptions, FsPolicy, GrepOptions,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/guard-fs-tests")
            .join(format!("{name}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test dir under .tmp");
        Self { path: base }
    }

    fn ws(&self) -> PathBuf {
        let p = self.path.join("workspace");
        fs::create_dir_all(&p).expect("create workspace dir");
        p
    }

    fn outside(&self) -> PathBuf {
        let p = self.path.join("outside");
        fs::create_dir_all(&p).expect("create outside dir");
        p
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn init_default(ws: &Path) -> GuardFs {
    let mut g = GuardFs::new(ws.to_path_buf());
    g.init(&FsPolicy::default()).expect("init default policy");
    g
}

#[test]
fn init_allowed_only_once() {
    let td = TestDir::new("init-once");
    let ws = td.ws();
    let mut g = GuardFs::new(ws);

    // Calling before init must fail closed.
    assert_eq!(g.list_dir(None).unwrap_err().kind, ErrorKind::GuardDenied);

    g.init(&FsPolicy::default()).expect("first init succeeds");
    let err = g.init(&FsPolicy::default()).unwrap_err();
    assert!(matches!(
        err.kind,
        ErrorKind::GuardDenied | ErrorKind::InvalidInput
    ));
}

#[test]
fn system_readonly_amboss_toml_and_git_dir_and_file() {
    let td = TestDir::new("sys-readonly");
    let ws = td.ws();
    fs::write(ws.join("amboss.toml"), "model = 'x'\n").unwrap();
    fs::create_dir_all(ws.join(".git/hooks")).unwrap();
    fs::write(ws.join(".git/config"), "[core]\n").unwrap();
    fs::write(ws.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();

    // Even with empty readonly_paths, amboss.toml and .git stay protected.
    let g = init_default(&ws);

    // Reading is allowed on readonly paths.
    assert_eq!(g.read_text("amboss.toml").unwrap(), "model = 'x'\n");
    assert_eq!(
        g.read_text("/workspace/amboss.toml").unwrap(),
        "model = 'x'\n"
    );
    assert_eq!(g.read_text(".git/config").unwrap(), "[core]\n");

    // Case-insensitive variants are also blocked for write/remove/rename/edit.
    for path in [
        "amboss.toml",
        "AMBOSS.TOML",
        "./Amboss.Toml",
        "/workspace/amboss.toml",
        "/WORKSPACE/AMBOSS.TOML",
        ".git",
        ".GIT",
        ".git/config",
        ".GIT/hooks/pre-commit",
    ] {
        assert_eq!(
            g.write_text(path, "hack").unwrap_err().kind,
            ErrorKind::GuardDenied,
            "write should be denied for {path}"
        );
        assert_eq!(
            g.remove(path, true).unwrap_err().kind,
            ErrorKind::GuardDenied,
            "remove should be denied for {path}"
        );
        assert_eq!(
            g.rename(path, "moved").unwrap_err().kind,
            ErrorKind::GuardDenied,
            "rename from should be denied for {path}"
        );
        assert_eq!(
            g.rename("ok.txt", path).unwrap_err().kind,
            ErrorKind::GuardDenied,
            "rename to should be denied for {path}"
        );
    }

    // Wait: `.gitignore` and `.github` must NOT be confused with `.git`!
    g.write_text(".gitignore", "target/\n").unwrap();
    g.mkdir(".github", false).unwrap();
    assert_eq!(g.read_text(".gitignore").unwrap(), "target/\n");

    // Test `.git` as a regular file (git worktree case).
    let td2 = TestDir::new("git-worktree-file");
    let ws2 = td2.ws();
    fs::write(ws2.join(".git"), "gitdir: /somewhere/.git/worktrees/wt\n").unwrap();
    let g2 = init_default(&ws2);
    assert!(g2.read_text(".git").unwrap().starts_with("gitdir:"));
    assert_eq!(
        g2.write_text(".git", "bad").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g2.edit(
            ".git",
            &[EditReplacement {
                old_text: "gitdir".into(),
                new_text: "evil".into()
            }]
        )
        .unwrap_err()
        .kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g2.remove(".git", false).unwrap_err().kind,
        ErrorKind::GuardDenied
    );
}

#[test]
fn unicode_nfc_nfd_and_case_insensitive_policy_matching() {
    let td = TestDir::new("unicode-nfc-nfd");
    let ws = td.ws();
    // Policy uses NFC "café.txt" and lowercase ".env".
    let nfc_name = "caf\u{00e9}.txt";
    let nfd_name = "cafe\u{0301}.txt";
    fs::write(ws.join(nfd_name), "secret").unwrap();
    fs::write(ws.join(".ENV"), "API_KEY=123").unwrap();

    let mut g = GuardFs::new(ws);
    g.init(&FsPolicy {
        denied_paths: vec![nfc_name.to_string(), ".env".to_string()],
        readonly_paths: vec!["re\u{0301}sum\u{00e9}.md".to_string()],
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        g.read_text(nfd_name).unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(g.stat(nfd_name).unwrap_err().kind, ErrorKind::GuardDenied);
    assert_eq!(
        g.read_text(".ENV").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(g.stat(".env").unwrap_err().kind, ErrorKind::GuardDenied);

    // Readonly NFD/NFC match:
    assert_eq!(
        g.write_text("r\u{00e9}sum\u{00e9}.md", "x")
            .unwrap_err()
            .kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.write_text("R\u{00c9}SUM\u{00c9}.MD", "x")
            .unwrap_err()
            .kind,
        ErrorKind::GuardDenied
    );
}

#[test]
fn path_normalization_and_traversal_rejection() {
    let td = TestDir::new("path-norm");
    let ws = td.ws();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
    let g = init_default(&ws);

    assert_eq!(g.read_text("src/main.rs").unwrap(), "fn main() {}\n");
    assert_eq!(g.read_text("./src/main.rs").unwrap(), "fn main() {}\n");
    assert_eq!(
        g.read_text("/workspace/src/main.rs").unwrap(),
        "fn main() {}\n"
    );
    assert_eq!(
        g.read_text("/workspace/./src//main.rs").unwrap(),
        "fn main() {}\n"
    );

    for bad in [
        "../outside.txt",
        "src/../../etc/passwd",
        "/etc/passwd",
        "/workspace2/foo",
        "src/foo\0bar",
    ] {
        assert_eq!(
            g.read_text(bad).unwrap_err().kind,
            ErrorKind::GuardDenied,
            "should reject {bad}"
        );
        assert_eq!(
            g.stat(bad).unwrap_err().kind,
            ErrorKind::GuardDenied,
            "stat should reject {bad}"
        );
    }

    // Returned paths have no leading slash.
    let list = g.list_dir(Some("/workspace/src")).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "main.rs");
    assert_eq!(list[0].path, "src/main.rs");
}

#[test]
fn denied_paths_no_existence_leak_and_filtered_from_listings() {
    let td = TestDir::new("denied-paths");
    let ws = td.ws();
    fs::write(ws.join(".env"), "SECRET=1").unwrap();
    fs::create_dir_all(ws.join("secrets")).unwrap();
    fs::write(ws.join("secrets/token.txt"), "tok").unwrap();
    fs::write(ws.join("public.txt"), "hello world").unwrap();
    fs::write(ws.join(".hidden"), "visible hidden").unwrap();

    let mut g = GuardFs::new(ws.clone());
    g.init(&FsPolicy {
        denied_paths: vec![".env".into(), "secrets/".into()],
        ..Default::default()
    })
    .unwrap();

    // Direct stat on existing AND non-existing denied paths returns identical guard_denied.
    let e_exist = g.stat(".env").unwrap_err();
    let e_nonexist = g.stat("secrets/does-not-exist.txt").unwrap_err();
    assert_eq!(e_exist.kind, ErrorKind::GuardDenied);
    assert_eq!(e_nonexist.kind, ErrorKind::GuardDenied);
    assert_eq!(e_exist.message, e_nonexist.message);

    // Non-denied missing path returns exists: false.
    let st = g.stat("nope.txt").unwrap();
    assert!(!st.exists);
    assert!(st.kind.is_none());
    assert_eq!(st.size, 0);

    // Directory stat returns size: 0.
    let dir_st = g.stat("").unwrap();
    assert!(dir_st.exists);
    assert_eq!(dir_st.kind, Some(DirEntryKind::Directory));
    assert_eq!(dir_st.size, 0);

    // Error messages must never leak host path.
    let miss_err = g.read_text("missing.txt").unwrap_err();
    assert!(
        !miss_err
            .message
            .contains(&ws.to_string_lossy().into_owned())
    );

    // list_dir excludes denied paths, includes non-denied hidden files, sorted by name.
    let entries = g.list_dir(None).unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".hidden", "public.txt"]);

    // find & grep return guard_denied when options.path itself is denied.
    assert_eq!(
        g.find(&FindOptions {
            path: Some("secrets".into()),
            ..Default::default()
        })
        .unwrap_err()
        .kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.grep(&GrepOptions {
            pattern: "tok".into(),
            path: Some("secrets".into()),
            glob: None,
            ignore_case: None,
            context: None,
            max_matches: None,
        })
        .unwrap_err()
        .kind,
        ErrorKind::GuardDenied
    );

    // find & grep omit denied paths from results.
    let found = g.find(&FindOptions::default()).unwrap();
    assert_eq!(found, vec![".hidden", "public.txt"]);
    let hits = g
        .grep(&GrepOptions {
            pattern: "SECRET|tok|hello".into(),
            path: None,
            glob: None,
            ignore_case: None,
            context: None,
            max_matches: None,
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "public.txt");
}

#[test]
fn parent_dir_remove_and_rename_blocked_when_containing_protected_entry() {
    let td = TestDir::new("parent-protect");
    let ws = td.ws();
    fs::create_dir_all(ws.join("cfg/sub")).unwrap();
    fs::write(ws.join("cfg/sub/prod.toml"), "ok = true").unwrap();
    fs::create_dir_all(ws.join("vault/inner")).unwrap();
    fs::write(ws.join("vault/inner/key"), "k").unwrap();

    let mut g = GuardFs::new(ws);
    g.init(&FsPolicy {
        readonly_paths: vec!["cfg/sub/prod.toml".into()],
        denied_paths: vec!["vault/inner/key".into()],
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        g.remove("cfg", true).unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.rename("cfg", "cfg2").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.remove("vault", true).unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.rename("vault", "vault2").unwrap_err().kind,
        ErrorKind::GuardDenied
    );

    // Both original files remain intact.
    assert!(g.stat("cfg/sub/prod.toml").unwrap().exists);
}

#[cfg(unix)]
#[test]
fn symlink_protection_blocks_escape_and_follow() {
    let td = TestDir::new("symlink");
    let ws = td.ws();
    let outside = td.outside();
    fs::write(outside.join("secret.txt"), "top secret").unwrap();
    fs::write(ws.join("real.txt"), "real").unwrap();
    fs::write(ws.join(".env"), "ENV=1").unwrap();

    symlink(outside.join("secret.txt"), ws.join("escape_file")).unwrap();
    symlink(&outside, ws.join("escape_dir")).unwrap();
    symlink(ws.join(".env"), ws.join("env_link")).unwrap();

    let mut g = GuardFs::new(ws);
    g.init(&FsPolicy {
        denied_paths: vec![".env".into()],
        ..Default::default()
    })
    .unwrap();

    // stat does NOT follow symlinks.
    let st = g.stat("escape_file").unwrap();
    assert!(st.exists);
    assert_eq!(st.kind, Some(DirEntryKind::Symlink));

    // Reading/writing/listing/editing through symlinks is refused.
    assert_eq!(
        g.read_text("escape_file").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.read_text("escape_dir/secret.txt").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.stat("escape_dir/secret.txt").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.read_text("env_link").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.write_text("escape_file", "pwn").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.list_dir(Some("escape_dir")).unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.rename("escape_file", "moved").unwrap_err().kind,
        ErrorKind::GuardDenied
    );
    assert_eq!(
        g.rename("real.txt", "escape_file").unwrap_err().kind,
        ErrorKind::GuardDenied
    );

    // find & grep never follow symlinked dirs or read symlinked files.
    let found = g.find(&FindOptions::default()).unwrap();
    assert_eq!(found, vec!["real.txt"]);
    let hits = g
        .grep(&GrepOptions {
            pattern: "top secret|ENV=1|real".into(),
            path: None,
            glob: None,
            ignore_case: None,
            context: None,
            max_matches: None,
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "real.txt");

    // Outside file was never modified.
    assert_eq!(
        fs::read_to_string(outside.join("secret.txt")).unwrap(),
        "top secret"
    );
}

#[test]
fn mkdir_remove_rename_constraints() {
    let td = TestDir::new("basic-ops");
    let ws = td.ws();
    let g = init_default(&ws);

    // mkdir recursive & non-recursive.
    assert!(g.mkdir("a/b/c", false).is_err());
    g.mkdir("a/b/c", true).unwrap();
    // recursive true on existing dir succeeds; false fails.
    g.mkdir("a/b/c", true).unwrap();
    assert!(g.mkdir("a/b/c", false).is_err());

    // write_text requires existing parent dir.
    assert!(g.write_text("missing_dir/f.txt", "x").is_err());
    g.write_text("a/f1.txt", "one").unwrap();
    g.write_text("a/f2.txt", "two").unwrap();

    // remove constraints.
    assert_eq!(g.remove("", true).unwrap_err().kind, ErrorKind::GuardDenied);
    assert!(g.remove("does-not-exist", false).is_err());
    assert!(g.remove("a", false).is_err()); // non-empty dir

    // rename constraints.
    assert_eq!(g.rename("", "x").unwrap_err().kind, ErrorKind::GuardDenied);
    assert!(g.rename("a", "a/b/into_self").is_err());
    assert!(g.rename("a/f1.txt", "a/b").is_err()); // file onto dir
    assert!(g.rename("a/b", "a/f1.txt").is_err()); // dir onto file
    g.mkdir("dest_dir", false).unwrap();
    assert!(g.rename("a/b", "dest_dir").is_err()); // dir onto existing dir

    // Regular file onto regular file overwrite IS allowed.
    g.rename("a/f1.txt", "a/f2.txt").unwrap();
    assert!(!g.stat("a/f1.txt").unwrap().exists);
    assert_eq!(g.read_text("a/f2.txt").unwrap(), "one");

    g.remove("a", true).unwrap();
    assert!(!g.stat("a").unwrap().exists);
}

#[test]
fn read_text_utf8_and_max_file_bytes_and_read_lines() {
    let td = TestDir::new("read-lines");
    let ws = td.ws();
    fs::write(ws.join("bin.dat"), [0xff, 0xfe, 0x00, 0x01]).unwrap();
    fs::write(ws.join("big.txt"), "line1\nline2\nline3\nline4\nline5\n").unwrap();

    let mut g = GuardFs::new(ws);
    g.init(&FsPolicy {
        max_file_bytes: 16,
        ..Default::default()
    })
    .unwrap();

    assert!(g.read_text("bin.dat").is_err());
    assert!(g.read_text("big.txt").is_err()); // 30 > 16
    assert!(g.write_text("too_big.txt", "12345678901234567").is_err());

    // read_lines succeeds for a slice within max_file_bytes even when whole file exceeds it.
    assert_eq!(g.read_lines("big.txt", 2, 3).unwrap(), "line2\nline3\n");
    // Out-of-bounds range exceeding max_file_bytes fails.
    assert!(g.read_lines("big.txt", 1, 5).is_err());
    // Invalid bounds fail.
    assert!(g.read_lines("big.txt", 0, 2).is_err());
    assert!(g.read_lines("big.txt", 4, 2).is_err());
    // Start past EOF returns empty string.
    assert_eq!(g.read_lines("big.txt", 99, 100).unwrap(), "");
}

#[test]
fn find_and_grep_respect_gitignore_git_glob_depth_context_and_caps() {
    let td = TestDir::new("find-grep");
    let ws = td.ws();
    fs::write(ws.join(".gitignore"), "*.log\nbuild/\n!important.log\n").unwrap();
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(ws.join("build")).unwrap();
    fs::write(ws.join("build/out.rs"), "fn ignored() {}\n").unwrap();
    fs::write(ws.join("debug.log"), "noise").unwrap();
    fs::write(ws.join("important.log"), "keep me").unwrap();
    fs::create_dir_all(ws.join("src/nested")).unwrap();
    fs::write(
        ws.join("src/main.rs"),
        "line1\nfn alpha() {}\nline3\nline4\nfn beta() {}\n",
    )
    .unwrap();
    fs::write(ws.join("src/nested/deep.rs"), "fn alpha() {}\n").unwrap();
    fs::write(ws.join("src/bin.dat"), [0x61, 0x00, 0x62, 0x63]).unwrap();

    let g = init_default(&ws);

    // .gitignore respected, .git skipped, negation works.
    let all_files = g
        .find(&FindOptions {
            kind: Some(DirEntryKind::File),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        all_files,
        vec![
            ".gitignore",
            "important.log",
            "src/bin.dat",
            "src/main.rs",
            "src/nested/deep.rs"
        ]
    );

    // glob without slash matches basename across subdirs.
    let rs = g
        .find(&FindOptions {
            glob: Some("*.rs".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rs, vec!["src/main.rs", "src/nested/deep.rs"]);

    // maxDepth relative to options.path.
    let shallow = g
        .find(&FindOptions {
            path: Some("src".into()),
            max_depth: Some(1),
            kind: Some(DirEntryKind::File),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(shallow, vec!["src/bin.dat", "src/main.rs"]);

    // maxResults cap.
    let capped = g
        .find(&FindOptions {
            max_results: Some(2),
            kind: Some(DirEntryKind::File),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(capped.len(), 2);

    // grep skips binary, clamps context to file bounds, supports regex and ignore_case.
    let hits = g
        .grep(&GrepOptions {
            pattern: r"FN (ALPHA|BETA)".into(),
            path: Some("src".into()),
            glob: Some("*.rs".into()),
            ignore_case: Some(true),
            context: Some(2),
            max_matches: Some(10),
        })
        .unwrap();
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].path, "src/main.rs");
    assert_eq!(hits[0].line, 2);
    assert_eq!(hits[0].before, vec!["line1"]); // clamped at start of file
    assert_eq!(hits[0].after, vec!["line3", "line4"]);
    assert_eq!(hits[1].line, 5);
    assert_eq!(hits[1].after, Vec::<String>::new()); // clamped at EOF

    // grep maxMatches cap.
    let one = g
        .grep(&GrepOptions {
            pattern: "alpha".into(),
            path: None,
            glob: None,
            ignore_case: None,
            context: None,
            max_matches: Some(1),
        })
        .unwrap();
    assert_eq!(one.len(), 1);
}

#[test]
fn atomic_edit_edge_cases_and_permissions() {
    let td = TestDir::new("atomic-edit");
    let ws = td.ws();
    let fpath = ws.join("code.txt");
    fs::write(&fpath, "aaa\r\nbbb\r\nccc\n").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&fpath, fs::Permissions::from_mode(0o755)).unwrap();

    let g = init_default(&ws);

    // Empty replacements rejected.
    assert_eq!(
        g.edit("code.txt", &[]).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    // Empty old_text rejected with index.
    let err = g
        .edit(
            "code.txt",
            &[EditReplacement {
                old_text: "".into(),
                new_text: "x".into(),
            }],
        )
        .unwrap_err();
    assert!(err.message.contains("0"));

    // 0-match rejected with index and match count, file untouched.
    let err = g
        .edit(
            "code.txt",
            &[EditReplacement {
                old_text: "aaa\nbbb".into(), // wrong line ending (LF vs CRLF)
                new_text: "ZZZ".into(),
            }],
        )
        .unwrap_err();
    assert!(err.message.contains("0") && err.message.contains("matched 0"));
    assert_eq!(g.read_text("code.txt").unwrap(), "aaa\r\nbbb\r\nccc\n");

    // Overlapping self-match ("aa" inside "aaa") counts as 2 matches and is rejected.
    let err = g
        .edit(
            "code.txt",
            &[EditReplacement {
                old_text: "aa".into(),
                new_text: "XX".into(),
            }],
        )
        .unwrap_err();
    assert!(err.message.contains("matched 2"));

    // Overlapping distinct replacements rejected, file untouched.
    let err = g
        .edit(
            "code.txt",
            &[
                EditReplacement {
                    old_text: "aaa\r\nbbb".into(),
                    new_text: "1".into(),
                },
                EditReplacement {
                    old_text: "bbb\r\nccc".into(),
                    new_text: "2".into(),
                },
            ],
        )
        .unwrap_err();
    assert!(err.message.contains("overlaps"));
    assert_eq!(g.read_text("code.txt").unwrap(), "aaa\r\nbbb\r\nccc\n");

    // Adjacent non-overlapping replacements ARE allowed (applied end-of-file downward).
    g.edit(
        "code.txt",
        &[
            EditReplacement {
                old_text: "aaa\r\n".into(),
                new_text: "AAA\r\n".into(),
            },
            EditReplacement {
                old_text: "bbb\r\n".into(),
                new_text: "BBB\r\n".into(),
            },
        ],
    )
    .unwrap();
    assert_eq!(g.read_text("code.txt").unwrap(), "AAA\r\nBBB\r\nccc\n");

    // Permissions preserved on edit.
    #[cfg(unix)]
    {
        let mode = fs::metadata(&fpath).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // No temp files left behind.
    let entries = g.list_dir(None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "code.txt");
}

#[test]
fn glob_matcher_and_gitignore_stack_edge_cases() {
    use amboss_guard_fs::glob_match::{GitignoreStack, GlobMatcher};

    // Invalid patterns rejected.
    assert_eq!(
        GlobMatcher::compile("").unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        GlobMatcher::compile("./").unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        GlobMatcher::compile("[unclosed").unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // `**/` matches zero, one, and multiple intermediate directories.
    let deep = GlobMatcher::compile("src/**/*.rs").unwrap();
    assert!(deep.matches("src/main.rs"));
    assert!(deep.matches("src/a/main.rs"));
    assert!(deep.matches("src/a/b/c/main.rs"));
    assert!(!deep.matches("other/main.rs"));

    // Character classes: negation `[!a-z]`, `[^0-9]`, leading `]` in `[]a]`, and escapes.
    let neg = GlobMatcher::compile("[!a-z].txt").unwrap();
    assert!(neg.matches("1.txt"));
    assert!(!neg.matches("a.txt"));

    let caret_neg = GlobMatcher::compile("[^0-9]?.log").unwrap();
    assert!(caret_neg.matches("ax.log"));
    assert!(!caret_neg.matches("5x.log"));

    let leading_bracket = GlobMatcher::compile("[]a].txt").unwrap();
    assert!(leading_bracket.matches("].txt"));
    assert!(leading_bracket.matches("a.txt"));
    assert!(!leading_bracket.matches("b.txt"));

    let escaped = GlobMatcher::compile(r"a\*b\?\[c\].txt").unwrap();
    assert!(escaped.matches("a*b?[c].txt"));
    assert!(!escaped.matches("axbyc.txt"));

    // GitignoreStack: nested negation, checkpoint/restore, escaped trailing space, anchored rules.
    let mut stack = GitignoreStack::new();
    stack.push_file(
        "",
        "# comment\n*.tmp\n/root_only.txt\ntrailing\\ \nsub/ignored/\n",
    );
    assert!(stack.is_ignored("foo.tmp", false));
    assert!(stack.is_ignored("a/b/foo.tmp", false));
    assert!(stack.is_ignored("root_only.txt", false));
    assert!(!stack.is_ignored("nested/root_only.txt", false));
    assert!(stack.is_ignored("trailing ", false));
    assert!(stack.is_ignored("sub/ignored", true));
    assert!(!stack.is_ignored("sub/ignored", false));

    let ckpt = stack.checkpoint();
    stack.push_file("sub", "!keep.tmp\nlocal.dat\n");
    assert!(!stack.is_ignored("sub/keep.tmp", false));
    assert!(stack.is_ignored("sub/local.dat", false));
    assert!(!stack.is_ignored("other/local.dat", false));

    stack.restore(ckpt);
    assert!(stack.is_ignored("sub/keep.tmp", false));
    assert!(!stack.is_ignored("sub/local.dat", false));
}

#[test]
fn policy_compile_rejects_invalid_paths_and_denied_overrides_readonly() {
    use amboss_guard_fs::policy::{CompiledPolicy, normalize_path};

    for bad in [
        "",
        ".",
        "/",
        "/workspace",
        "/workspace/",
        "..",
        "a/../b",
        "a\0b",
    ] {
        let res = CompiledPolicy::compile(&FsPolicy {
            denied_paths: vec![bad.to_owned()],
            ..Default::default()
        });
        assert!(
            res.is_err(),
            "expected compile error for denied_path={bad:?}"
        );

        let res_ro = CompiledPolicy::compile(&FsPolicy {
            readonly_paths: vec![bad.to_owned()],
            ..Default::default()
        });
        assert!(
            res_ro.is_err(),
            "expected compile error for readonly_path={bad:?}"
        );
    }

    // When a path is both readonly and denied, denied must win with sanitized "access denied".
    let policy = CompiledPolicy::compile(&FsPolicy {
        readonly_paths: vec!["dual.txt".into(), "amboss.toml".into()],
        denied_paths: vec!["dual.txt".into()],
        ..Default::default()
    })
    .unwrap();

    let dual = normalize_path("dual.txt").unwrap();
    let read_err = policy.check_read(&dual).unwrap_err();
    let write_err = policy.check_write(&dual).unwrap_err();
    let rem_err = policy.check_remove_or_rename(&dual, "remove").unwrap_err();
    assert_eq!(read_err.kind, ErrorKind::GuardDenied);
    assert_eq!(read_err.message, "access denied");
    assert_eq!(write_err.kind, ErrorKind::GuardDenied);
    assert_eq!(write_err.message, "access denied");
    assert_eq!(rem_err.kind, ErrorKind::GuardDenied);
    assert_eq!(rem_err.message, "access denied");
}

#[test]
fn file_op_boundaries_read_lines_crlf_multibyte_edit_and_temp_cleanup() {
    let td = TestDir::new("op-boundaries");
    let ws = td.ws();
    fs::write(ws.join("crlf.txt"), "one\r\ntwo\r\nthree").unwrap();
    fs::write(ws.join("mb.txt"), "あああ").unwrap();

    let mut g = GuardFs::new(ws.clone());
    g.init(&FsPolicy {
        max_file_bytes: 16,
        ..Default::default()
    })
    .unwrap();

    // Exact max_file_bytes (16 bytes) succeeds; 17 bytes fails.
    g.write_text("exact.txt", "0123456789abcdef").unwrap();
    assert_eq!(g.read_text("exact.txt").unwrap(), "0123456789abcdef");
    assert_eq!(
        g.write_text("over.txt", "0123456789abcdefX")
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );

    // read_lines with CRLF and missing trailing newline.
    assert_eq!(g.read_lines("crlf.txt", 1, 2).unwrap(), "one\r\ntwo\r\n");
    assert_eq!(g.read_lines("crlf.txt", 3, 3).unwrap(), "three");

    // Overlapping multibyte self-match ("ああ" in "あああ") must be detected as 2 matches.
    let err = g
        .edit(
            "mb.txt",
            &[EditReplacement {
                old_text: "ああ".into(),
                new_text: "い".into(),
            }],
        )
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert!(err.message.contains("matched 2"), "msg={}", err.message);

    // Edit expanding content past max_file_bytes must fail without modifying file or leaving temps.
    let err = g
        .edit(
            "mb.txt",
            &[EditReplacement {
                old_text: "あああ".into(),
                new_text: "0123456789abcdefX".into(),
            }],
        )
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert_eq!(g.read_text("mb.txt").unwrap(), "あああ");

    // Failed write to non-regular target leaves no `.amboss-tmp-*` files behind.
    g.mkdir("a_dir", false).unwrap();
    assert_eq!(
        g.write_text("a_dir", "nope").unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Rename onto self succeeds as a regular-file rename and keeps contents intact.
    g.rename("exact.txt", "exact.txt").unwrap();
    assert_eq!(g.read_text("exact.txt").unwrap(), "0123456789abcdef");

    let entries = g.list_dir(None).unwrap();
    assert!(
        entries.iter().all(|e| !e.name.starts_with(".amboss-tmp-")),
        "unexpected temp file left behind: {entries:?}"
    );
}

mod prop_tests {
    use amboss_guard_fs::fs_impl::apply_atomic_replacements;
    use amboss_guard_fs::glob_match::GlobMatcher;
    use amboss_guard_fs::policy::{CompiledPolicy, normalize_path};
    use amboss_guard_fs::types::{EditReplacement, ErrorKind, FsPolicy};
    use proptest::prelude::*;

    fn safe_segment() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9_\\-]{1,10}".prop_filter("not dot", |s| s != "." && s != "..")
    }

    proptest! {
        #[test]
        fn prop_normalize_path_rejects_nul_traversal_and_outside_absolute(
            prefix in "[a-zA-Z0-9_/]{0,12}",
            suffix in "[a-zA-Z0-9_/]{0,12}",
        ) {
            let with_nul = format!("{prefix}\0{suffix}");
            prop_assert_eq!(normalize_path(&with_nul).unwrap_err().kind, ErrorKind::GuardDenied);

            let with_dotdot = format!("{prefix}/../{suffix}");
            prop_assert_eq!(normalize_path(&with_dotdot).unwrap_err().kind, ErrorKind::GuardDenied);

            let outside_abs = format!("/notworkspace/{suffix}");
            prop_assert_eq!(normalize_path(&outside_abs).unwrap_err().kind, ErrorKind::GuardDenied);
        }

        #[test]
        fn prop_compiled_policy_invariants(
            parent in safe_segment(),
            child in safe_segment(),
            extra in prop::collection::vec(safe_segment(), 0..4),
        ) {
            let protected = format!("{parent}/{child}");
            let mut denied_paths = vec![protected.clone()];
            let mut readonly_paths = vec![protected.clone()];
            for seg in &extra {
                readonly_paths.push(seg.clone());
            }
            let policy = CompiledPolicy::compile(&FsPolicy {
                readonly_paths,
                denied_paths: std::mem::take(&mut denied_paths),
                ..Default::default()
            }).unwrap();

            // System readonly entries are always protected regardless of case.
            for sys in ["amboss.toml", "AMBOSS.TOML", ".git", ".GIT", ".git/config"] {
                let rel = normalize_path(sys).unwrap();
                prop_assert!(policy.is_readonly(&rel));
                prop_assert_eq!(policy.check_write(&rel).unwrap_err().kind, ErrorKind::GuardDenied);
                prop_assert_eq!(policy.check_remove_or_rename(&rel, "remove").unwrap_err().kind, ErrorKind::GuardDenied);
            }

            // Denied always takes precedence over readonly with uniform error message.
            let target_rel = normalize_path(&protected).unwrap();
            let err_r = policy.check_read(&target_rel).unwrap_err();
            let err_w = policy.check_write(&target_rel).unwrap_err();
            prop_assert_eq!(err_r.kind, ErrorKind::GuardDenied);
            prop_assert_eq!(err_r.message, "access denied");
            prop_assert_eq!(err_w.kind, ErrorKind::GuardDenied);
            prop_assert_eq!(err_w.message, "access denied");

            // Parent directory containing a protected descendant cannot be removed or renamed.
            let parent_rel = normalize_path(&parent).unwrap();
            prop_assert!(policy.has_protected_descendant(&parent_rel));
            prop_assert_eq!(
                policy.check_remove_or_rename(&parent_rel, "remove").unwrap_err().kind,
                ErrorKind::GuardDenied
            );
        }

        #[test]
        fn prop_apply_atomic_replacements_never_panics_and_preserves_semantics(
            original in ".{0,80}",
            reps in prop::collection::vec((".{0,16}", ".{0,16}"), 0..5),
        ) {
            let replacements: Vec<EditReplacement> = reps
                .into_iter()
                .map(|(old_text, new_text)| EditReplacement { old_text, new_text })
                .collect();
            let res = apply_atomic_replacements(&original, &replacements);
            if let Ok(updated) = res {
                prop_assert!(!replacements.is_empty());
                let expected_len = replacements.iter().fold(original.len() as isize, |acc, r| {
                    acc - (r.old_text.len() as isize) + (r.new_text.len() as isize)
                });
                prop_assert_eq!(updated.len() as isize, expected_len);
                for r in &replacements {
                    prop_assert!(!r.old_text.is_empty());
                    prop_assert!(updated.contains(&r.new_text));
                }
            }
        }

        #[test]
        fn prop_apply_atomic_replacements_multi_span_success(
            parts in prop::collection::vec("[a-z0-9あいう]{1,12}", 2..=6),
            new_vals in prop::collection::vec("[A-Z0-9😀]{0,12}", 1..=5),
            reverse_order in any::<bool>(),
        ) {
            // Construct a document with guaranteed unique delimiter-tagged tokens.
            let mut original = String::new();
            let mut expected = String::new();
            let mut replacements = Vec::new();
            let replace_count = (parts.len() - 1).min(new_vals.len());

            for (i, part) in parts.iter().enumerate() {
                original.push_str(part);
                expected.push_str(part);
                if i < replace_count {
                    let old_tok = format!("<<TOK_{i}>>");
                    let new_tok = &new_vals[i];
                    original.push_str(&old_tok);
                    expected.push_str(new_tok);
                    replacements.push(EditReplacement {
                        old_text: old_tok,
                        new_text: new_tok.clone(),
                    });
                }
            }
            if reverse_order {
                replacements.reverse();
            }

            let updated = apply_atomic_replacements(&original, &replacements)
                .expect("disjoint unique replacements must succeed");
            prop_assert_eq!(updated, expected);
        }

        #[test]
        fn prop_glob_matcher_never_panics(
            pat in "[a-zA-Z0-9/*?\\[\\]!^\\\\.-]{0,24}",
            text in "[a-zA-Z0-9/.-]{0,32}",
        ) {
            if let Ok(matcher) = GlobMatcher::compile(&pat) {
                let _ = matcher.matches(&text);
            }
        }
    }
}
