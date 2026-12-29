//! Test the release build and formula with stand-ins for cargo, lipo and rustup.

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

struct Build {
    repo: PathBuf,
}

impl Drop for Build {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repo);
    }
}

impl Build {
    fn new(name: &str) -> Self {
        let repo = tmp(name);
        let bin = repo.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(repo.join("packaging")).unwrap();
        std::fs::copy(SCRIPT, repo.join("packaging/release.sh")).unwrap();
        Self::skill(&repo, "Use when a task needs a SaaS API");
        Self::describe(&repo, env!("CARGO_PKG_DESCRIPTION"));
        script(
            &bin.join("cargo"),
            "#!/bin/sh\necho \"$*\" >>builds\nfor a; do case \"$prev\" in --target) t=$a ;; esac; prev=$a; done\n\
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
        // The build never signs. Record attempts even if the build ignores a failure.
        for tool in ["codesign", "notarytool", "security"] {
            script(
                &bin.join(tool),
                &format!("#!/bin/sh\necho \"{tool} $*\" >>signing\nexit 1\n"),
            );
        }
        // xcrun also answers the system's own shims (--show-sdk-path).
        script(
            &bin.join("xcrun"),
            "#!/bin/sh\ncase \" $* \" in\n\
             *\\ codesign\\ * | *\\ notarytool\\ * | *\\ stapler\\ *) echo \"xcrun $*\" >>signing; exit 1 ;;\n\
             esac\nexec /usr/bin/xcrun \"$@\"\n",
        );
        Self { repo }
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

    fn run(&self, args: &[&str]) -> Output {
        let path = format!("{}:/usr/bin:/bin", self.repo.join("bin").display());
        Command::new("./packaging/release.sh")
            .current_dir(&self.repo)
            .args(args)
            .env_clear()
            .env("HOME", &self.repo)
            .env("PATH", path)
            .output()
            .unwrap()
    }
}

#[test]
fn build_writes_a_universal_formula_without_signing_or_credentials() {
    let build = Build::new("formula");
    let out = build.run(&["build", "v1.2.3", "dist"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        std::fs::read_to_string(build.repo.join("builds")).unwrap(),
        "build --release --locked --quiet -p sesame --target aarch64-apple-darwin\n\
         build --release --locked --quiet -p sesame --target x86_64-apple-darwin\n"
    );
    let formula = std::fs::read_to_string(build.repo.join("dist/sesame.rb")).unwrap();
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
        !build.repo.join("signing").exists(),
        "the build signed: {}",
        std::fs::read_to_string(build.repo.join("signing")).unwrap_or_default()
    );
}

#[test]
fn the_formula_is_marked_for_agents_only_where_the_repo_holds_a_skill() {
    let build = Build::new("audience");
    std::fs::remove_dir_all(build.repo.join("skills")).unwrap();
    let out = build.run(&["build", "v1.2.3", "dist"]);
    assert!(out.status.success(), "{out:?}");
    let formula = std::fs::read_to_string(build.repo.join("dist/sesame.rb")).unwrap();
    assert!(
        !formula.contains("audience") && !formula.contains("agent-when"),
        "{formula}"
    );
}

#[test]
fn a_build_refuses_a_desc_off_the_standard_before_it_builds() {
    let build = Build::new("desc");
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
        Build::describe(&build.repo, desc);
        for args in [&["dry"][..], &["build", "v1.2.3", "out"]] {
            let out = build.run(args);
            assert!(!out.status.success(), "{desc:?} {args:?}: {out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains(why), "{desc:?} {args:?}: {stderr}");
        }
    }
    assert!(
        !build.repo.join("builds").exists(),
        "a refused desc was built"
    );
}

#[test]
fn skill_description_allows_150_characters_and_refuses_151_before_building() {
    let build = Build::new("when-length");
    let args = &["build", "v1.2.3", "dist"];
    let text = "é".repeat(141);
    Build::skill(&build.repo, &format!(">\n  Use when\n  {text}."));
    let out = build.run(args);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("over 150 characters"), "{stderr}");
    assert!(!build.repo.join("builds").exists());

    Build::skill(&build.repo, &format!("'Use when {text}'"));
    let out = build.run(args);
    assert!(out.status.success(), "{out:?}");
    let formula = std::fs::read_to_string(build.repo.join("dist/sesame.rb")).unwrap();
    assert!(formula.contains(&format!("# agent-when: Use when {text}\n")));
}

#[test]
fn a_build_refuses_a_skill_that_does_not_say_when_to_reach_for_sesame() {
    let build = Build::new("when");
    Build::skill(
        &build.repo,
        "Sign in to SaaS APIs. Use when a task needs one.",
    );
    for args in [&["dry"][..], &["build", "v1.2.3", "out"]] {
        let out = build.run(args);
        assert!(!out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("skills/sesame/SKILL.md's description does not begin with `Use when`"),
            "{args:?}: {stderr}"
        );
    }
    assert!(
        !build.repo.join("builds").exists(),
        "a refused skill was built"
    );
}
