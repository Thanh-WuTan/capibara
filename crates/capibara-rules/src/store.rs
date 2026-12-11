//! Installed packs and the lock file.
//!
//! Packs are installed into a directory of packs, by name, and a lock file
//! records the exact version, source, and Git commit of each one, so that
//! results can be reproduced. Packs come from Git repositories, whose tags
//! name versions, or from local directories. Installation runs the `git`
//! command; analysis never touches the network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::pack::{Pack, PackError, load_pack};

/// An error from installing or finding packs.
#[derive(Debug, Error)]
pub enum StoreError {
    /// A pack is invalid.
    #[error(transparent)]
    Pack(#[from] PackError),
    /// A file operation failed.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// Git failed.
    #[error("git {command} failed: {message}")]
    Git {
        /// The git command.
        command: String,
        /// Git's error output.
        message: String,
    },
    /// Something else is wrong.
    #[error("{0}")]
    Other(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// An installed pack, as the lock file records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    /// The pack name.
    pub name: String,
    /// The installed version.
    pub version: String,
    /// Where the pack came from: a Git URL, or a local directory.
    pub source: String,
    /// True if the source is a Git repository.
    pub git: bool,
    /// The versions that `pack update` may move to.
    pub requirement: String,
    /// The Git commit, for packs from Git.
    pub commit: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct LockFile {
    #[serde(default)]
    pack: Vec<LockEntry>,
}

/// The directory of installed packs.
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Opens the store in a directory, which needn't exist yet.
    pub fn open(root: impl Into<PathBuf>) -> Store {
        Store { root: root.into() }
    }

    /// Returns the default directory: `CAPIBARA_HOME`, or `capibara` under
    /// `XDG_DATA_HOME`, or `~/.local/share/capibara`.
    pub fn default_root() -> PathBuf {
        if let Some(home) = std::env::var_os("CAPIBARA_HOME") {
            return PathBuf::from(home);
        }
        if let Some(data) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(data).join("capibara");
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
        home.join(".local/share/capibara")
    }

    /// Returns the store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn packs(&self) -> PathBuf {
        self.root.join("packs")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("packs.lock")
    }

    /// Returns the lock entries, by name.
    pub fn lock(&self) -> Result<BTreeMap<String, LockEntry>, StoreError> {
        let path = self.lock_path();
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let text = std::fs::read_to_string(&path).map_err(io(&path))?;
        let file: LockFile = toml::from_str(&text)
            .map_err(|error| StoreError::Other(format!("{}: {error}", path.display())))?;
        Ok(file
            .pack
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect())
    }

    fn write_lock(&self, entries: &BTreeMap<String, LockEntry>) -> Result<(), StoreError> {
        let file = LockFile {
            pack: entries.values().cloned().collect(),
        };
        let text = format!(
            "# Installed rule packs. Capibara writes this file; don't edit it.\n{}",
            toml::to_string(&file).map_err(|error| StoreError::Other(error.to_string()))?
        );
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let path = self.lock_path();
        std::fs::write(&path, text).map_err(io(&path))
    }

    /// Returns the installed packs, in the order of the lock file.
    pub fn installed(&self) -> Result<Vec<Pack>, StoreError> {
        self.lock()?
            .keys()
            .map(|name| Ok(load_pack(&self.packs().join(name))?))
            .collect()
    }

    /// Installs a pack and the packs it depends on. `source` is a local
    /// directory, or a Git URL with an optional `@` and a version or
    /// version requirement, such as `https://example.com/core.git@^1.0`.
    /// Returns the entries that changed.
    pub fn add(&self, source: &str) -> Result<Vec<LockEntry>, StoreError> {
        let mut lock = self.lock()?;
        let mut changed = Vec::new();
        self.add_one(source, &mut lock, &mut changed, 0)?;
        self.write_lock(&lock)?;
        Ok(changed)
    }

    fn add_one(
        &self,
        source: &str,
        lock: &mut BTreeMap<String, LockEntry>,
        changed: &mut Vec<LockEntry>,
        depth: usize,
    ) -> Result<String, StoreError> {
        if depth > 16 {
            return Err(StoreError::Other(
                "pack dependencies nest too deeply".into(),
            ));
        }
        std::fs::create_dir_all(self.packs()).map_err(io(&self.packs()))?;
        let staging = self.root.join(format!(".staging-{}", std::process::id()));
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        let local = Path::new(source);
        let entry = if local.is_dir() {
            copy_tree(local, &staging)?;
            let pack = load_pack(&staging)?;
            let absolute = std::fs::canonicalize(local).map_err(io(local))?;
            LockEntry {
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.to_string(),
                source: absolute.display().to_string(),
                git: false,
                requirement: "*".into(),
                commit: None,
            }
        } else {
            let (url, requirement) = split_source(source)?;
            let tag = choose_tag(&url, &requirement)?;
            git(&[
                "-c",
                "advice.detachedHead=false",
                "clone",
                "--quiet",
                "--depth",
                "1",
                "--branch",
                &tag.0,
                &url,
                &staging.display().to_string(),
            ])?;
            let commit = git(&["-C", &staging.display().to_string(), "rev-parse", "HEAD"])?;
            let dot_git = staging.join(".git");
            std::fs::remove_dir_all(&dot_git).map_err(io(&dot_git))?;
            let pack = load_pack(&staging)?;
            if pack.manifest.version != tag.1 {
                return Err(StoreError::Other(format!(
                    "tag {} of {url} holds version {} of {}",
                    tag.0, pack.manifest.version, pack.manifest.name
                )));
            }
            LockEntry {
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.to_string(),
                source: url,
                git: true,
                requirement: requirement.to_string(),
                commit: Some(commit.trim().to_string()),
            }
        };
        let pack = load_pack(&staging)?;
        let target = self.packs().join(&entry.name);
        if target.exists() {
            std::fs::remove_dir_all(&target).map_err(io(&target))?;
        }
        std::fs::rename(&staging, &target).map_err(io(&target))?;
        let name = entry.name.clone();
        if lock.get(&name) != Some(&entry) {
            changed.push(entry.clone());
        }
        lock.insert(name.clone(), entry);

        // Dependencies.
        for (dependency_name, dependency) in &pack.manifest.dependencies {
            let requirement = dependency.version.clone().unwrap_or(VersionReq::STAR);
            let satisfied = lock.get(dependency_name).is_some_and(|installed| {
                Version::parse(&installed.version)
                    .is_ok_and(|version| requirement.matches(&version))
            });
            if satisfied {
                continue;
            }
            let source = match (&dependency.git, &dependency.path) {
                (Some(url), _) => format!("{url}@{requirement}"),
                (None, Some(path)) if local.is_dir() => local.join(path).display().to_string(),
                _ => {
                    return Err(StoreError::Other(format!(
                        "{name} depends on {dependency_name} by path, which only works for packs installed from a directory"
                    )));
                }
            };
            let installed = self.add_one(&source, lock, changed, depth + 1)?;
            if installed != *dependency_name {
                return Err(StoreError::Other(format!(
                    "{name} depends on {dependency_name}, but its source holds {installed}"
                )));
            }
        }
        Ok(name)
    }

    /// Moves Git packs to the newest versions that their requirements
    /// allow. Returns the entries that changed.
    pub fn update(&self) -> Result<Vec<LockEntry>, StoreError> {
        let lock = self.lock()?;
        let mut changed = Vec::new();
        for entry in lock.values().filter(|entry| entry.git) {
            let requirement = VersionReq::parse(&entry.requirement).unwrap_or(VersionReq::STAR);
            let (_, version) = choose_tag(&entry.source, &requirement)?;
            if version.to_string() != entry.version {
                changed.extend(self.add(&format!("{}@{}", entry.source, entry.requirement))?);
            }
        }
        Ok(changed)
    }

    /// Finds the packs that a pack depends on: from paths next to it, or
    /// from the installed packs.
    pub fn dependencies(&self, pack: &Pack) -> Result<Vec<Pack>, StoreError> {
        let mut found: Vec<Pack> = Vec::new();
        let mut work = vec![pack.clone()];
        let installed = self.installed().unwrap_or_default();
        while let Some(current) = work.pop() {
            for (name, dependency) in &current.manifest.dependencies {
                if found.iter().any(|known| &known.manifest.name == name)
                    || name == &pack.manifest.name
                {
                    continue;
                }
                let dependency_pack = match &dependency.path {
                    Some(path) => load_pack(&current.root.join(path))?,
                    None => installed
                        .iter()
                        .find(|candidate| &candidate.manifest.name == name)
                        .cloned()
                        .ok_or_else(|| {
                            StoreError::Other(format!(
                                "{} needs pack {name}; install it with capibara pack add",
                                current.manifest.name
                            ))
                        })?,
                };
                if let Some(requirement) = &dependency.version
                    && !requirement.matches(&dependency_pack.manifest.version)
                {
                    return Err(StoreError::Other(format!(
                        "{} needs {name} {requirement}, but {} is available",
                        current.manifest.name, dependency_pack.manifest.version
                    )));
                }
                work.push(dependency_pack.clone());
                found.push(dependency_pack);
            }
        }
        Ok(found)
    }
}

/// Splits a Git source into the URL and the version requirement. A version
/// such as `1.2.0` means exactly that version.
fn split_source(source: &str) -> Result<(String, VersionReq), StoreError> {
    if let Some((url, version)) = source.rsplit_once('@')
        && !version.contains('/')
        && !version.contains(':')
        && !url.is_empty()
    {
        let requirement = match Version::parse(version) {
            Ok(exact) => VersionReq::parse(&format!("={exact}")),
            Err(_) => VersionReq::parse(version),
        }
        .map_err(|error| StoreError::Other(format!("bad version {version:?}: {error}")))?;
        return Ok((url.to_string(), requirement));
    }
    Ok((source.to_string(), VersionReq::STAR))
}

/// Returns the tag of the newest version of a repository that meets the
/// requirement. Tags name versions, with or without a leading `v`.
fn choose_tag(url: &str, requirement: &VersionReq) -> Result<(String, Version), StoreError> {
    let output = git(&["ls-remote", "--tags", "--refs", url])?;
    let mut best: Option<(String, Version)> = None;
    for line in output.lines() {
        let Some(tag) = line
            .split('\t')
            .nth(1)
            .and_then(|reference| reference.strip_prefix("refs/tags/"))
        else {
            continue;
        };
        let Ok(version) = Version::parse(tag.strip_prefix('v').unwrap_or(tag)) else {
            continue;
        };
        if requirement.matches(&version) && best.as_ref().is_none_or(|(_, known)| version > *known)
        {
            best = Some((tag.to_string(), version));
        }
    }
    best.ok_or_else(|| {
        StoreError::Other(format!(
            "{url} has no version tag that matches {requirement}"
        ))
    })
}

/// Runs git and returns its output.
fn git(arguments: &[&str]) -> Result<String, StoreError> {
    let output = Command::new("git")
        .args(arguments)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|error| StoreError::Git {
            command: arguments.join(" "),
            message: error.to_string(),
        })?;
    if !output.status.success() {
        return Err(StoreError::Git {
            command: arguments.join(" "),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Copies a directory, without `.git` directories.
fn copy_tree(from: &Path, to: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(to).map_err(io(to))?;
    for entry in std::fs::read_dir(from).map_err(io(from))? {
        let entry = entry.map_err(io(from))?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        if entry.file_name() == ".git" {
            continue;
        }
        if path.is_dir() {
            copy_tree(&path, &target)?;
        } else {
            std::fs::copy(&path, &target).map_err(io(&path))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_sources() {
        let (url, requirement) = split_source("https://example.com/core.git@^1.2").unwrap();
        assert_eq!(url, "https://example.com/core.git");
        assert!(requirement.matches(&Version::new(1, 3, 0)));
        let (_, exact) = split_source("https://example.com/core.git@1.2.0").unwrap();
        assert!(exact.matches(&Version::new(1, 2, 0)));
        assert!(!exact.matches(&Version::new(1, 2, 1)));
        let (url, any) = split_source("git@example.com:team/core.git").unwrap();
        assert_eq!(url, "git@example.com:team/core.git");
        assert_eq!(any, VersionReq::STAR);
        assert!(split_source("https://example.com/core.git@one").is_err());
    }
}
