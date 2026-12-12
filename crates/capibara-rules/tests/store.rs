//! Tests of installing packs, with local Git repositories.

use std::path::{Path, PathBuf};
use std::process::Command;

use capibara_rules::{Store, load_pack};

/// A temporary directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("capibara-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(directory: &Path, arguments: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git {arguments:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

/// Writes a version of a pack and tags it.
fn release(repository: &Path, manifest: &str, rule: &str, tag: &str) {
    std::fs::create_dir_all(repository.join("rules")).unwrap();
    std::fs::write(repository.join("pack.toml"), manifest).unwrap();
    std::fs::write(repository.join("rules/main.rule"), rule).unwrap();
    git(repository, &["add", "-A"]);
    git(repository, &["commit", "-q", "-m", tag]);
    git(repository, &["tag", tag]);
}

const RULE: &str =
    "rule one { meta { name = \"one\" scope = function } match(F) :- function(F). }\n";

#[test]
fn installs_updates_and_resolves_packs() {
    let scratch = Scratch::new("store");
    let core = scratch.0.join("core");
    std::fs::create_dir_all(&core).unwrap();
    git(&core, &["init", "-q"]);
    release(
        &core,
        "[pack]\nname = \"core\"\nversion = \"1.0.0\"\nschema = \"^0.2\"\n",
        RULE,
        "v1.0.0",
    );
    release(
        &core,
        "[pack]\nname = \"core\"\nversion = \"1.1.0\"\nschema = \"^0.2\"\n",
        RULE,
        "v1.1.0",
    );

    let net = scratch.0.join("net");
    std::fs::create_dir_all(&net).unwrap();
    git(&net, &["init", "-q"]);
    let manifest = format!(
        "[pack]\nname = \"net\"\nversion = \"0.1.0\"\nschema = \"^0.2\"\n\n[dependencies]\ncore = {{ git = \"{}\", version = \"^1.0\" }}\n",
        core.display()
    );
    let net_rule = "rule two { meta { name = \"two\" scope = function } match(F) :- capability(core.one, F). }\n";
    release(&net, &manifest, net_rule, "0.1.0");

    let store = Store::open(scratch.0.join("home"));
    // An exact version.
    let added = store.add(&format!("{}@1.0.0", core.display())).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].version, "1.0.0");
    assert!(
        added[0]
            .commit
            .as_ref()
            .is_some_and(|commit| commit.len() == 40)
    );

    // The dependency is already met, so only net installs. A file URL
    // names a Git repository, where a plain path would name a directory.
    let added = store.add(&format!("file://{}", net.display())).unwrap();
    assert_eq!(
        added
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["net"]
    );
    let lock = store.lock().unwrap();
    assert_eq!(lock["core"].version, "1.0.0");
    assert!(lock["net"].git);

    // An exact version stays where it is.
    assert!(store.update().unwrap().is_empty());
    // A requirement moves to the newest matching version.
    store.add(&format!("{}@^1.0", core.display())).unwrap();
    assert_eq!(store.lock().unwrap()["core"].version, "1.1.0");

    // Installed packs and their dependencies.
    let installed = store.installed().unwrap();
    assert_eq!(installed.len(), 2);
    let net_pack = installed
        .iter()
        .find(|pack| pack.manifest.name == "net")
        .unwrap();
    let dependencies = store.dependencies(net_pack).unwrap();
    assert_eq!(dependencies.len(), 1);
    assert_eq!(dependencies[0].manifest.name, "core");
    // The installed copy has no Git directory.
    assert!(!store.root().join("packs/core/.git").exists());

    // A version that doesn't exist.
    let error = store.add(&format!("{}@^2.0", core.display())).unwrap_err();
    assert!(error.to_string().contains("no version tag"), "{error}");
}

#[test]
fn installs_packs_from_directories() {
    let scratch = Scratch::new("store-local");
    let source = scratch.0.join("local");
    std::fs::create_dir_all(source.join("rules/nested")).unwrap();
    std::fs::write(
        source.join("pack.toml"),
        "[pack]\nname = \"local\"\nversion = \"0.2.0\"\nschema = \"^0.2\"\n",
    )
    .unwrap();
    std::fs::write(source.join("rules/nested/a.rule"), RULE).unwrap();
    std::fs::write(source.join("rules/readme.txt"), "not a rule").unwrap();
    let store = Store::open(scratch.0.join("home"));
    let added = store.add(&source.display().to_string()).unwrap();
    assert_eq!(added[0].name, "local");
    assert!(!added[0].git);
    let pack = load_pack(&store.root().join("packs/local")).unwrap();
    assert_eq!(pack.files.len(), 1);
    assert_eq!(pack.files[0].0, "rules/nested/a.rule");
    assert!(pack.supports_schema("0.2.0"));
    assert!(!pack.supports_schema("0.1.0"));
    assert!(!pack.supports_schema("0.3.0"));
}
