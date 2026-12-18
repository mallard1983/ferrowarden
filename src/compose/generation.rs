//! What each `up` ran, kept for as long as a container of it exists.
//!
//! A generation is a root-only directory
//! `<state>/generations/<project>/<id>/` with the rendered file Compose was
//! run with, copies of the files it hands to services, and a record of what
//! the checks found. `start`, `stop` and `restart` use that file and never
//! render again, and a recheck judges a running container by the record of
//! the generation its label names.
//!
//! An id is the time it was made, in nanoseconds and 20 digits, and a random
//! part, so the ids of a project sort by age and the last one is current.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::policy::Verdict;
use super::{reason, Refusal};
use crate::install::fsx::{fill_random, hex};

const RENDERED: &str = "compose.json";
const RECORD: &str = "record.json";
const NEW_RECORD: &str = "record.json.new";
/// The most bytes of a record that are read.
const MAX_RECORD: u64 = 16 * 1024 * 1024;

/// What is kept about a generation beside the rendered file. No value of the
/// project is in it: names and paths only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub project: String,
    /// The registration it was checked with, for a recheck after the
    /// registration is gone.
    pub registration: String,
    /// The host the protected inputs were checked against, as the ticket of
    /// the `up` or `pull` named it: a recheck judges them by the records of
    /// this host, whatever host the ticket of the recheck names, so one
    /// machine listed under two host names does not lose a generation to a
    /// recheck made through the other. A record without it (from a build
    /// before the field) is unreadable, and is treated as one is: nothing
    /// is judged or removed by it.
    pub host: String,
    /// The SSH port of that host, as the ticket of the `up` or `pull` named
    /// it: a record of a file is of a host and a port.
    pub port: u16,
    /// The inputs that were protected then, each as Ferrowarden wrote it.
    pub protected: BTreeSet<String>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub(crate) struct Generation {
    pub id: String,
    pub dir: PathBuf,
}

fn state_failed<T, E>(_: E) -> Result<T, Refusal> {
    Err(Refusal(reason::STATE_FAILED))
}

fn make_dir(path: &Path) -> Result<(), Refusal> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => state_failed(e),
    }
}

/// Makes a file that must not be there yet, and syncs it.
pub(crate) fn write_new(path: &Path, content: &[u8], mode: u32) -> Result<(), Refusal> {
    // data-inventory: compose-helper-generation, compose-helper-log
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .or_else(state_failed)?;
    file.write_all(content).or_else(state_failed)?;
    use std::os::unix::fs::PermissionsExt;
    // data-inventory: compose-helper-generation, compose-helper-log
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .or_else(state_failed)?;
    file.sync_all().or_else(state_failed)
}

fn sync_dir(path: &Path) -> Result<(), Refusal> {
    std::fs::File::open(path)
        .and_then(|d| d.sync_all())
        .or_else(state_failed)
}

impl Generation {
    /// Makes an empty generation directory under `base`
    /// (`<state>/generations`).
    pub(crate) fn create(base: &Path, project: &str) -> Result<Self, Refusal> {
        make_dir(base)?;
        base.parent().map_or(Ok(()), sync_dir)?;
        let of_project = base.join(project);
        make_dir(&of_project)?;
        sync_dir(base)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .or_else(state_failed)?
            .as_nanos();
        // A clock that was set back must not make the new one the older one.
        let last = list(base, project)?
            .last()
            .and_then(|g| g.id.split('-').next()?.parse::<u128>().ok())
            .unwrap_or(0);
        let mut random = [0u8; 8];
        fill_random(&mut random).or_else(state_failed)?;
        let id = format!("{:020}-{}", nanos.max(last + 1), hex(&random));
        let dir = of_project.join(&id);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .or_else(state_failed)?;
        make_dir(&dir.join("files"))?;
        Ok(Self { id, dir })
    }

    /// Where the copy of the `n`th handed file is.
    pub(crate) fn file(&self, n: usize) -> PathBuf {
        self.dir.join("files").join(n.to_string())
    }

    pub(crate) fn rendered(&self) -> PathBuf {
        self.dir.join(RENDERED)
    }

    /// Writes what the generation is. Without the record it is not one:
    /// [`list`] leaves it out and [`sweep`] removes it.
    pub(crate) fn save(&self, rendered: &[u8], record: &Record) -> Result<(), Refusal> {
        write_new(&self.rendered(), rendered, 0o600)?;
        let record = serde_json::to_vec(record).or_else(state_failed)?;
        // Under another name first: half a record is none.
        let new = self.dir.join(NEW_RECORD);
        write_new(&new, &record, 0o600)?;
        sync_dir(&self.dir.join("files"))?;
        sync_dir(&self.dir)?;
        // data-inventory: compose-helper-generation
        std::fs::rename(&new, self.dir.join(RECORD)).or_else(state_failed)?;
        sync_dir(&self.dir)?;
        self.dir.parent().map_or(Ok(()), sync_dir)
    }

    pub(crate) fn record(&self) -> Result<Record, Refusal> {
        let path = self.dir.join(RECORD);
        let len = std::fs::metadata(&path).or_else(state_failed)?.len();
        if len > MAX_RECORD {
            return state_failed(());
        }
        let data = std::fs::read(&path).or_else(state_failed)?;
        serde_json::from_slice(&data).or_else(state_failed)
    }

    pub(crate) fn remove(&self) -> Result<(), Refusal> {
        // The record goes first, so one removed half-way is not taken for a
        // whole one.
        // data-inventory: compose-helper-generation
        match std::fs::remove_file(self.dir.join(RECORD)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return state_failed(e),
        }
        // data-inventory: compose-helper-generation
        std::fs::remove_dir_all(&self.dir).or_else(state_failed)
    }
}

fn entries(dir: &Path) -> Result<Vec<String>, Refusal> {
    let read = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return state_failed(e),
    };
    let mut out = Vec::new();
    for entry in read {
        let name = entry.or_else(state_failed)?.file_name();
        out.push(name.into_string().or_else(state_failed)?);
    }
    out.sort();
    Ok(out)
}

/// Every project that has generations.
pub(crate) fn projects(base: &Path) -> Result<Vec<String>, Refusal> {
    entries(base)
}

/// A project's whole generations, oldest first.
pub(crate) fn list(base: &Path, project: &str) -> Result<Vec<Generation>, Refusal> {
    let dir = base.join(project);
    Ok(entries(&dir)?
        .into_iter()
        .map(|id| Generation {
            dir: dir.join(&id),
            id,
        })
        .filter(|g| g.dir.join(RECORD).is_file())
        .collect())
}

/// Removes every generation of the project, whole or not, that `keep` does
/// not name.
pub(crate) fn sweep(
    base: &Path,
    project: &str,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(), Refusal> {
    let dir = base.join(project);
    for id in entries(&dir)? {
        if !keep(&id) {
            Generation {
                dir: dir.join(&id),
                id,
            }
            .remove()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            project: "app".into(),
            registration: "target a\n".into(),
            host: "a.lab".into(),
            port: 22,
            protected: BTreeSet::new(),
            verdict: Verdict::default(),
        }
    }

    #[test]
    fn the_last_whole_generation_is_the_current_one() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("generations");
        assert!(list(&base, "app").unwrap().is_empty());
        let a = Generation::create(&base, "app").unwrap();
        a.save(b"{}", &record()).unwrap();
        let b = Generation::create(&base, "app").unwrap();
        b.save(b"{}", &record()).unwrap();
        // Cut short: no record.
        let c = Generation::create(&base, "app").unwrap();
        write_new(&c.rendered(), b"{}", 0o600).unwrap();
        write_new(&c.dir.join(NEW_RECORD), b"{", 0o600).unwrap();
        let ids: Vec<String> = list(&base, "app")
            .unwrap()
            .into_iter()
            .map(|g| g.id)
            .collect();
        assert_eq!(ids, [a.id.clone(), b.id.clone()]);
        assert_eq!(b.record().unwrap().project, "app");

        sweep(&base, "app", &|id| id == b.id).unwrap();
        assert!(!a.dir.exists() && b.dir.exists() && !c.dir.exists());
    }

    #[test]
    fn a_record_keeps_its_host_and_one_without_is_unreadable() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("generations");
        let g = Generation::create(&base, "app").unwrap();
        g.save(b"{}", &record()).unwrap();
        assert_eq!(g.record().unwrap().host, "a.lab");
        // A record made before the field existed.
        let json = std::fs::read_to_string(g.dir.join(RECORD)).unwrap();
        assert!(json.contains("\"host\":\"a.lab\""));
        let old = json.replace("\"host\":\"a.lab\",", "");
        assert_ne!(old, json);
        std::fs::write(g.dir.join(RECORD), old).unwrap();
        assert_eq!(g.record().unwrap_err().0, reason::STATE_FAILED);
    }

    #[test]
    fn a_clock_set_back_does_not_make_the_new_one_older() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("generations");
        let future = format!("{:020}-{}", u64::MAX, "0".repeat(16));
        let dir = base.join("app").join(&future);
        std::fs::create_dir_all(dir.join("files")).unwrap();
        Generation {
            id: future.clone(),
            dir,
        }
        .save(b"{}", &record())
        .unwrap();
        let g = Generation::create(&base, "app").unwrap();
        assert!(g.id > future);
    }

    #[test]
    fn the_directories_are_closed_to_everyone_else() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("generations");
        let g = Generation::create(&base, "app").unwrap();
        for dir in [&base, &base.join("app"), &g.dir, &g.dir.join("files")] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }
}
