//! `packaging/release.sh` without building or publishing: `check-tag`, and
//! `prepare`, `publish` and `cut` (both) with cargo, lipo, rustup and gh faked
//! and origin a bare repo here.
//! The real two-arch build is `release.sh dry`, which gate.sh runs.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/packaging/release.sh");

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sesame-release-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn script(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn check_tag_takes_only_a_version_tag() {
    let run = |tag: &str| {
        Command::new("sh")
            .arg(SCRIPT)
            .args(["check-tag", tag])
            .output()
            .unwrap()
            .status
            .code()
    };
    for good in ["v0.1.0", "v1.22.333"] {
        assert_eq!(run(good), Some(0), "{good}");
    }
    for bad in [
        "", "v1", "v1.2", "1.2.3", "v1.2.3.4", "v1..3", "v1.2.x", "v1.2.3;x",
    ] {
        assert_eq!(run(bad), Some(2), "{bad:?}");
    }
}

/// A repo holding release.sh, with origin a bare repo, and fakes ahead on
/// PATH: `gh workflow run` makes run <n+1>, which `gh run view` reports as
/// the cut's RUN_ENDS, its jobs JOBS (a line each: id, conclusion, runner,
/// steps run), read as GitHub's JSON through the script's own --jq. The first
/// LOST runs fail with the jobs LOST_JOBS, by default one GitHub gave no
/// runner. The first JOBS_FAILS reads
/// of a run's jobs fail as `gh api` does, the error's body on stdout, with no
/// newline after it and then with one. After the dispatch, the first
/// LIST_FAILS `gh run list` and the first VIEW_FAILS `gh run view` fail with
/// HTTP 500; `gh run cancel` is recorded with the tag origin holds when it is
/// called. `gh.builds` has a line for each arch built, `gh.pushes` one for
/// each ref pushed to origin, `gh.lists` one for each `gh run list`. GitHub
/// makes run UNANSWERED, and its `gh workflow run` fails. With TERM_IN=sleep
/// the script gets TERM in its first sleep, with TERM_IN=dispatch as it
/// dispatches a run GitHub never has.
struct Cut {
    dir: PathBuf,
    repo: PathBuf,
    origin: PathBuf,
}

impl Cut {
    fn new(name: &str) -> Cut {
        let dir = tmp(name);
        let (bin, repo, origin) = (dir.join("bin"), dir.join("repo"), dir.join("origin.git"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(repo.join("packaging")).unwrap();
        std::fs::copy(SCRIPT, repo.join("packaging/release.sh")).unwrap();
        Cut::skill(&repo, "Use when a task needs a SaaS API");
        Cut::describe(&repo, env!("CARGO_PKG_DESCRIPTION"));
        script(
            &bin.join("cargo"),
            "#!/bin/sh\necho \"$*\" >>$FAKE_GH.builds\nfor a; do case \"$prev\" in --target) t=$a ;; esac; prev=$a; done\n\
             mkdir -p target/$t/release\n\
             printf '#!/bin/sh\\necho \"sesame %s\"\\n' \"$SESAME_RELEASE\" >target/$t/release/sesame\n\
             chmod +x target/$t/release/sesame\n",
        );
        script(
            &bin.join("lipo"),
            "#!/bin/sh\ncase \"$1\" in -archs) echo \"x86_64 arm64\" ;; -create) cp \"$4\" \"$3\" ;; esac\n",
        );
        script(
            &bin.join("rustup"),
            &format!(
                "#!/bin/sh\ncase \"$1\" in which) echo '{}/cargo' ;; esac\n",
                bin.display()
            ),
        );
        script(
            &bin.join("gh"),
            "#!/bin/sh\ns=$FAKE_GH\n\
             fail() { c=$(( $(cat $s.$1 2>/dev/null || echo 0) + 1 )); echo $c >$s.$1;\n\
             [ $c -gt \"$2\" ] || { echo 'failed: HTTP 500' >&2; exit 1; }; }\n\
             case \"$1 $2\" in\n\
             \"workflow run\") [ \"$TERM_IN\" != dispatch ] || { kill -TERM $PPID; exit 143; }; echo \"$*\" >>$s.calls; n=$(( $(cat $s.n) + 1 )); echo $n >$s.n;\n\
             [ $n != \"$UNANSWERED\" ] || { echo 'HTTP 502: Server Error' >&2; exit 1; } ;;\n\
             \"run list\") echo \"$*\" >>$s.lists; n=$(cat $s.n); [ \"$n\" = 0 ] || { fail list \"${LIST_FAILS:-0}\"; echo \"$n\"; } ;;\n\
             \"run view\") case \"$*\" in *--log-failed*) echo \"the run's failed log\" ;;\n\
             *) fail view \"${VIEW_FAILS:-0}\"; [ \"$3\" -gt \"${LOST:-0}\" ] || RUN_ENDS='completed failure'; echo \"$RUN_ENDS\" ;; esac ;;\n\
             \"api \"*/runs/*/jobs) c=$(( $(cat $s.jobs 2>/dev/null || echo 0) + 1 )); echo $c >$s.jobs\n\
             [ $c -gt \"${JOBS_FAILS:-0}\" ] || { printf '{\"status\":\"500\"}'; [ $c = 1 ] || echo; exit 1; }\n\
             n=${2%/jobs}; n=${n##*/}; [ $n -gt \"${LOST:-0}\" ] || JOBS=${LOST_JOBS-10$n cancelled 0 0}\n\
             echo \"${JOBS-10$n success 7 3}\" | jq -Rn '{jobs: [inputs | select(. != \"\") | split(\" \") |\n\
             {id: .[0], conclusion: .[1], runner_id: (.[2] | fromjson), steps: [range(.[3] | tonumber)]}]}' | jq -r \"$4\" ;;\n\
             \"api \"*/check-runs/*/annotations) n=${2%/annotations}; echo \"why job ${n##*/} is red\" ;;\n\
             \"run cancel\") echo \"run cancel $3 tag=$(cd \"${s%/gh}/origin.git/refs/tags\" && echo *)\" >>$s.calls ;;\n\
             esac\n",
        );
        // Simulate TERM reaching both the release script and its sleep.
        script(
            &bin.join("sleep"),
            "#!/bin/sh\n[ \"$TERM_IN\" != sleep ] || { kill -TERM $PPID; exit 143; }\nexec /bin/sleep \"$@\"\n",
        );
        // ADR 0003: only the tap signs. A cut that reached for a signing
        // tool would leave its call here.
        for tool in ["codesign", "notarytool", "security"] {
            script(
                &bin.join(tool),
                &format!("#!/bin/sh\necho \"{tool} $*\" >>\"$FAKE_GH.signing\"\nexit 1\n"),
            );
        }
        // xcrun also answers the system's own shims (--show-sdk-path).
        script(
            &bin.join("xcrun"),
            "#!/bin/sh\ncase \" $* \" in\n\
             *\\ codesign\\ * | *\\ notarytool\\ * | *\\ stapler\\ *) echo \"xcrun $*\" >>\"$FAKE_GH.signing\"; exit 1 ;;\n\
             esac\nexec /usr/bin/xcrun \"$@\"\n",
        );
        std::fs::write(dir.join("gh.n"), "0\n").unwrap();
        git(&dir, &["init", "-q", "--template=", "--bare", "origin.git"]);
        // No push looks for objects to pack: nothing here checks it.
        git(&origin, &["config", "receive.autogc", "false"]);
        std::fs::create_dir_all(origin.join("hooks")).unwrap();
        script(
            &origin.join("hooks/post-receive"),
            "#!/bin/sh\ncat >>\"$FAKE_GH.pushes\"\n",
        );
        git(&repo, &["init", "-q", "--template="]);
        git(&repo, &["add", "."]);
        git(
            &repo,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "one",
            ],
        );
        git(
            &repo,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        Cut { dir, repo, origin }
    }

    /// The repo's skill, its frontmatter's description `when`.
    fn skill(repo: &Path, when: &str) {
        std::fs::create_dir_all(repo.join("skills/sesame")).unwrap();
        let skill = format!("---\nname: sesame\ndescription: {when}\n---\n\n# sesame\n");
        std::fs::write(repo.join("skills/sesame/SKILL.md"), skill).unwrap();
    }

    /// The repo's Cargo.toml, its [package] description `desc`.
    fn describe(repo: &Path, desc: &str) {
        let toml = format!(
            "[workspace]\n[package]\nname = \"sesame\"\ndescription = \"{desc}\"\n[dependencies]\n"
        );
        std::fs::write(repo.join("Cargo.toml"), toml).unwrap();
    }

    fn run(&self, ends: &str, env: &[(&str, &str)]) -> Output {
        self.release(&["cut", "v1.2.3"], ends, env)
    }

    fn release(&self, args: &[&str], ends: &str, env: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        // ADR 0003: a cut needs no tap token on the host, only `gh` (here
        // the stand-in): nothing of the caller's environment reaches it but
        // PATH and HOME, so no GH_TOKEN, HOMEBREW_TAP_TOKEN or the like.
        Command::new("sh")
            .current_dir(&self.repo)
            .arg("packaging/release.sh")
            .args(args)
            .env_clear()
            .env("HOME", std::env::var("HOME").unwrap())
            .env("PATH", path)
            .env("FAKE_GH", self.dir.join("gh"))
            .env("RELEASE_WAIT_LIMIT", "20")
            .env("RUN_ENDS", ends)
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }

    /// How many lines of the stand-ins' record `gh.<of>` hold `what`.
    fn count(&self, of: &str, what: &str) -> usize {
        let record = std::fs::read_to_string(self.dir.join(format!("gh.{of}"))).unwrap();
        record.lines().filter(|l| l.contains(what)).count()
    }

    /// The tags origin holds, read as the files a push writes, with no git
    /// started: the cases of a table ask often.
    fn tagged(&self) -> String {
        let tags = std::fs::read_dir(self.origin.join("refs/tags")).unwrap();
        let names = tags.map(|t| t.unwrap().file_name().into_string().unwrap());
        names.collect::<Vec<_>>().join(" ")
    }

    /// GitHub and origin as `new` made them, the stand-ins' records gone,
    /// and what `prepare` left kept: a publish after it starts afresh.
    fn reset(&self) {
        for entry in std::fs::read_dir(&self.dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("gh.")
            {
                std::fs::remove_file(path).unwrap();
            }
        }
        std::fs::write(self.dir.join("gh.n"), "0\n").unwrap();
        for tag in std::fs::read_dir(self.origin.join("refs/tags")).unwrap() {
            std::fs::remove_file(tag.unwrap().path()).unwrap();
        }
    }
}

#[test]
fn cut_builds_one_universal_formula_runs_the_taps_workflow_and_keeps_the_tag() {
    let cut = Cut::new("cut");
    let out = cut.run("completed success", &[]);
    assert!(out.status.success(), "{out:?}");
    let calls = std::fs::read_to_string(cut.dir.join("gh.calls")).unwrap();
    assert_eq!(
        calls.trim(),
        "workflow run release.yml -R sunfmin/homebrew-tap -f repo=sesame -f tag=v1.2.3"
    );
    let formula = std::fs::read_to_string(cut.repo.join("dist/sesame.rb")).unwrap();
    for line in [
        "url \"@URL@\"",
        "sha256 \"@SHA256@\"",
        "version \"1.2.3\"",
        "assert_equal \"sesame #{version}\", shell_output(\"#{bin}/sesame --version\").strip",
    ] {
        assert!(formula.contains(line), "{line}: {formula}");
    }
    assert!(!formula.contains("on_arm") && !formula.contains("depends_on arch"));
    assert!(
        formula.contains(&format!("  desc \"{}\"\n", env!("CARGO_PKG_DESCRIPTION"))),
        "{formula}"
    );
    assert!(
        formula.contains(
            "class Sesame < Formula\n  # audience: agent\n  # agent-when: Use when a task needs a SaaS API\n  desc "
        ),
        "{formula}"
    );
    assert_eq!(formula.matches("# audience: agent").count(), 1, "{formula}");
    assert!(
        !cut.dir.join("gh.signing").exists(),
        "the cut signed: {}",
        std::fs::read_to_string(cut.dir.join("gh.signing")).unwrap_or_default()
    );
    assert_eq!(cut.tagged(), "v1.2.3");
    let head = git(&cut.repo, &["rev-parse", "HEAD"]);
    assert_eq!(git(&cut.origin, &["rev-parse", "refs/tags/v1.2.3"]), head);
    assert_eq!(git(&cut.repo, &["tag"]), "", "cut created a local tag");

    // A retry reuses the tag on HEAD and leaves it even if the run fails.
    assert!(cut.run("completed success", &[]).status.success());
    let failed = cut.run("completed failure", &[("JOBS", "11 failure 7 3")]);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(cut.count("pushes", "refs/tags/v1.2.3"), 1);
    assert_eq!(
        cut.tagged(),
        "v1.2.3",
        "the cut took away a tag it did not push"
    );
    git(
        &cut.repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "two",
        ],
    );
    let out = cut.run("completed success", &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not HEAD"));
    assert_eq!(git(&cut.origin, &["rev-parse", "refs/tags/v1.2.3"]), head);
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn prepare_builds_and_publish_tags_dispatches_and_waits_for_what_was_prepared() {
    let cut = Cut::new("parts");
    let publish = |tag: &str| cut.release(&["publish", tag], "completed success", &[]);
    let refused = |tag: &str| {
        let out = publish(tag);
        assert!(!out.status.success(), "{tag}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let fix = format!("packaging/release.sh prepare {tag}");
        assert!(stderr.contains(&fix), "{stderr}");
    };
    refused("v1.2.3");
    let out = cut.release(&["prepare", "v1.2.3"], "completed success", &[]);
    assert!(out.status.success(), "{out:?}");
    refused("v1.2.4");
    assert_eq!(cut.count("builds", "--target"), 2);
    for record in ["gh.calls", "gh.pushes"] {
        assert!(!cut.dir.join(record).exists(), "{record} before publish");
    }

    let out = publish("v1.2.3");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(cut.count("builds", "--target"), 2, "publish built");
    assert_eq!(cut.count("calls", "workflow run"), 1);
    assert_eq!(cut.count("pushes", "refs/tags/v1.2.3"), 1);
    assert_eq!(cut.tagged(), "v1.2.3");

    let who = ["-c", "user.name=t", "-c", "user.email=t@t"];
    let commit = ["commit", "-q", "--allow-empty", "-m", "two"];
    git(&cut.repo, &[&who[..], &commit[..]].concat());
    refused("v1.2.3");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_publish_ended_by_term_leaves_the_tag_only_to_a_run_that_goes_on() {
    let cut = Cut::new("term");
    let out = cut.release(&["prepare", "v1.2.3"], "queued ", &[]);
    assert!(out.status.success(), "{out:?}");
    for (name, ends, env, left) in [
        ("going", "queued ", &[("TERM_IN", "sleep")][..], "v1.2.3"),
        (
            "after-lost",
            "queued ",
            &[("TERM_IN", "sleep"), ("LOST", "1")],
            "",
        ),
        ("unsent", "queued ", &[("TERM_IN", "dispatch")], ""),
    ] {
        cut.reset();
        let out = cut.release(&["publish", "v1.2.3"], ends, env);
        assert_eq!(out.status.code(), Some(143), "{name}: {out:?}");
        assert_eq!(cut.tagged(), left, "{name}: {out:?}");
        let calls = std::fs::read_to_string(cut.dir.join("gh.calls")).unwrap_or_default();
        assert!(!calls.contains("run cancel"), "{name}: {calls}");
        if name == "unsent" {
            // Only the lookup before dispatch runs.
            assert_eq!(cut.count("lists", ""), 1, "{name}: {out:?}");
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.contains("sesame v1.2.3 is left to its run, with its tag: https://github.com/sunfmin/homebrew-tap/actions/runs/1"),
            !left.is_empty(),
            "{name}: {stderr}"
        );
    }
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_cut_past_its_limit_cancels_its_run_then_takes_its_tag_away() {
    let cut = Cut::new("limit");
    let out = cut.release(&["prepare", "v1.2.3"], "queued ", &[]);
    assert!(out.status.success(), "{out:?}");
    // A clock that counts the runs dispatched, so the limit is up on the run
    // after the lost ones.
    script(
        &cut.dir.join("bin/date"),
        "#!/bin/sh\nexec cat \"$FAKE_GH.n\"\n",
    );
    let awaits = "11 skipped null 0\n12 null 0 0";
    let green_awaits = "11 success 7 3\n12 null 0 0";
    let busy = "11 success 7 3\n12 null 7 1";
    let busy_awaits = "11 null 7 1\n12 null 0 0";
    let failed_awaits = "11 failure 7 3\n12 null 0 0";
    for (ends, jobs, jobs_fails, lost, code) in [
        ("queued ", awaits, 0, 0, 75),
        ("in_progress ", awaits, 0, 0, 75),
        ("in_progress ", green_awaits, 0, 0, 75),
        // The lost run took the time this one needed.
        ("in_progress ", busy, 0, 1, 75),
        ("in_progress ", busy_awaits, 0, 1, 75),
        // Slow; a job failed; someone's approval; jobs never read; no job.
        ("in_progress ", busy, 0, 0, 1),
        ("in_progress ", busy_awaits, 0, 0, 1),
        ("in_progress ", failed_awaits, 0, 0, 1),
        ("in_progress ", failed_awaits, 0, 1, 1),
        ("waiting ", awaits, 0, 0, 1),
        ("waiting ", awaits, 0, 1, 1),
        ("queued ", awaits, 5, 0, 1),
        ("in_progress ", "", 0, 1, 1),
    ] {
        cut.reset();
        let run = lost + 1;
        let env = [
            ("JOBS", jobs),
            ("JOBS_FAILS", &jobs_fails.to_string()),
            ("LOST", &lost.to_string()),
            ("RELEASE_WAIT_LIMIT", &run.to_string()),
            ("RELEASE_POLL", "0"),
        ];
        let out = cut.release(&["publish", "v1.2.3"], ends, &env);
        let case = format!("{ends}{jobs:?}, {jobs_fails} reads failed, {lost} lost");
        assert_eq!(out.status.code(), Some(code), "{case}: {out:?}");
        let still = format!("still '{ends}'");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&still),
            "{case}: {out:?}"
        );
        let calls = std::fs::read_to_string(cut.dir.join("gh.calls")).unwrap();
        assert_eq!(
            calls.lines().last(),
            Some(format!("run cancel {run} tag=v1.2.3").as_str()),
            "{case}: the run is cancelled while its tag is still on origin: {calls}"
        );
        assert_eq!(
            cut.tagged(),
            "",
            "{case}: the tag of a failed cut is still on origin"
        );
    }
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_dispatch_that_fails_after_github_made_its_run_cancels_it_then_takes_the_tag_away() {
    let cut = Cut::new("unanswered");
    let out = cut.release(&["prepare", "v1.2.3"], "queued ", &[]);
    assert!(out.status.success(), "{out:?}");
    for (run, lost) in [("1", "0"), ("2", "1")] {
        cut.reset();
        let env = [("UNANSWERED", run), ("LOST", lost), ("RELEASE_POLL", "0")];
        let out = cut.release(&["publish", "v1.2.3"], "queued ", &env);
        assert!(!out.status.success(), "{run}: {out:?}");
        let calls = std::fs::read_to_string(cut.dir.join("gh.calls")).unwrap();
        assert_eq!(
            calls.lines().last(),
            Some(format!("run cancel {run} tag=v1.2.3").as_str()),
            "{calls}"
        );
        assert_eq!(cut.count("calls", "run cancel"), 1, "{calls}");
        assert_eq!(cut.tagged(), "", "{run}: {out:?}");
    }
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_cut_polls_again_after_gh_fails_and_dispatches_a_run_never_given_a_runner_again() {
    let cut = Cut::new("lost");
    let out = cut.run(
        "completed success",
        &[
            ("LOST", "1"),
            ("JOBS_FAILS", "2"),
            ("LIST_FAILS", "1"),
            ("VIEW_FAILS", "2"),
            ("RELEASE_POLL", "0"),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("why job 101 is red"), "{stderr}");
    assert!(!stderr.contains("status"), "{stderr}");
    // Each poll of gh that failed was tried again.
    assert!(
        stderr.contains("gh run list failed; trying again"),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("gh run view 1 failed; trying again").count(),
        2,
        "{stderr}"
    );
    assert_eq!(cut.count("calls", "workflow run"), 2);
    assert_eq!(cut.count("calls", "run cancel"), 0);
    assert_eq!(
        cut.count("builds", "--target"),
        2,
        "one build of two arches"
    );
    assert_eq!(cut.count("pushes", "refs/tags/v1.2.3"), 1);
    assert_eq!(cut.tagged(), "v1.2.3");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_run_whose_macos_job_alone_never_got_a_runner_is_dispatched_again() {
    let cut = Cut::new("partly");
    let jobs = "11 success 7 3\n12 skipped null 0\n13 cancelled 0 0\n14 cancelled 7 1";
    let env = [("LOST", "1"), ("LOST_JOBS", jobs), ("RELEASE_POLL", "0")];
    let out = cut.run("completed success", &env);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(cut.count("calls", "workflow run"), 2);
    assert_eq!(cut.tagged(), "v1.2.3");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn any_other_red_run_fails_the_cut_at_once_with_its_annotations() {
    let cut = Cut::new("red");
    let failed = "12 cancelled 0 0\n11 failure 7 3";
    for (ends, jobs, lost) in [
        ("completed failure", failed, 0),
        // The last run decides, whatever the one before it lacked.
        ("completed failure", failed, 1),
        ("completed failure", "11 skipped null 0", 0),
        ("completed cancelled", "11 cancelled 0 0", 0),
        ("completed failure", "", 0),
    ] {
        cut.reset();
        let env = [
            ("JOBS", jobs),
            ("LOST", &lost.to_string()),
            ("RELEASE_POLL", "0"),
        ];
        let out = cut.run(ends, &env);
        assert_eq!(out.status.code(), Some(1), "{ends} {jobs:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("the run's failed log"), "{stderr}");
        for job in jobs.lines() {
            let why = format!("why job {} is red", &job[..2]);
            assert!(stderr.contains(&why), "{why}: {stderr}");
        }
        assert_eq!(
            cut.count("calls", "workflow run"),
            lost + 1,
            "{ends} {jobs:?}: dispatched again"
        );
        assert_eq!(cut.tagged(), "");
    }
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_cut_whose_runs_never_get_a_runner_fails_at_its_limit_saying_so() {
    let cut = Cut::new("starved");
    let out = cut.run(
        "completed success",
        &[
            ("LOST", "99"),
            ("RELEASE_WAIT_LIMIT", "1"),
            ("RELEASE_POLL", "1"),
        ],
    );
    assert_eq!(out.status.code(), Some(75), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("; GitHub gave no runner to run 1"),
        "{stderr}"
    );
    assert_eq!(cut.tagged(), "");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn the_formula_is_marked_for_agents_only_where_the_repo_holds_a_skill() {
    let cut = Cut::new("audience");
    std::fs::remove_dir_all(cut.repo.join("skills")).unwrap();
    let out = cut.release(&["build", "v1.2.3", "dist"], "", &[]);
    assert!(out.status.success(), "{out:?}");
    let formula = std::fs::read_to_string(cut.repo.join("dist/sesame.rb")).unwrap();
    assert!(
        !formula.contains("audience") && !formula.contains("agent-when"),
        "{formula}"
    );
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_build_refuses_a_desc_off_the_standard_before_it_builds() {
    let cut = Cut::new("desc");
    let long = "Calls ".to_string() + &"x".repeat(75);
    for (desc, why) in [
        (
            "The x binary: parses a command",
            "says 'binary' or 'parses a command'",
        ),
        ("", "is empty"),
        (
            "Sesame signs in to SaaS APIs",
            "starts with the tool's name",
        ),
        (
            "Parses a command line",
            "says 'binary' or 'parses a command'",
        ),
        ("Signs in to SaaS APIs.", "ends with a period"),
        (long.as_str(), "is 81 characters, over 80"),
    ] {
        Cut::describe(&cut.repo, desc);
        for args in [
            &["dry"][..],
            &["build", "v1.2.3", "out"],
            &["cut", "v1.2.3"],
        ] {
            let out = cut.release(args, "completed success", &[]);
            assert!(!out.status.success(), "{desc:?} {args:?}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains(why), "{desc:?} {args:?}: {stderr}");
        }
    }
    assert!(
        !cut.dir.join("gh.builds").exists(),
        "a refused desc was built"
    );
    assert!(
        !cut.dir.join("gh.calls").exists(),
        "a refused desc was dispatched"
    );
    assert_eq!(cut.tagged(), "");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn skill_description_allows_150_characters_and_refuses_151_before_building() {
    let cut = Cut::new("when-length");
    let args = &["build", "v1.2.3", "dist"];
    let text = "é".repeat(141);
    Cut::skill(&cut.repo, &format!(">\n  Use when\n  {text}."));
    let out = cut.release(args, "", &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("over 150 characters"), "{stderr}");
    assert!(!cut.dir.join("gh.builds").exists());

    Cut::skill(&cut.repo, &format!("'Use when {text}'"));
    let out = cut.release(args, "", &[]);
    assert!(out.status.success(), "{out:?}");
    let formula = std::fs::read_to_string(cut.repo.join("dist/sesame.rb")).unwrap();
    assert!(formula.contains(&format!("# agent-when: Use when {text}\n")));
    std::fs::remove_dir_all(&cut.dir).unwrap();
}

#[test]
fn a_build_refuses_a_skill_that_does_not_say_when_to_reach_for_sesame() {
    let cut = Cut::new("when");
    Cut::skill(
        &cut.repo,
        "Sign in to SaaS APIs. Use when a task needs one.",
    );
    for args in [
        &["dry"][..],
        &["build", "v1.2.3", "out"],
        &["cut", "v1.2.3"],
    ] {
        let out = cut.release(args, "completed success", &[]);
        assert!(!out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("skills/sesame/SKILL.md's description does not begin with `Use when`"),
            "{args:?}: {stderr}"
        );
    }
    assert!(
        !cut.dir.join("gh.builds").exists(),
        "a refused skill was built"
    );
    assert!(
        !cut.dir.join("gh.calls").exists(),
        "a refused skill was dispatched"
    );
    assert_eq!(cut.tagged(), "");
    std::fs::remove_dir_all(&cut.dir).unwrap();
}
