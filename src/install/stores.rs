//! Whether Docker or Podman holds containers, by what each keeps on disk.
//!
//! Podman runs containers without any API service, and a Docker daemon can
//! listen on a socket nobody found. So the container list of the runtimes'
//! sockets is not enough on its own: if a runtime's own state has containers
//! and no Docker-API socket of that runtime answered in the same call, the
//! mounts cannot be seen and the answer is "unknown" ([`super::mounts`]).
//!
//! * Docker: the data root is `data-root` of the default `daemon.json` when
//!   it is set (an absolute path), else `/var/lib/docker`. It has containers
//!   when `<root>/containers` has any entry.
//! * Podman (rootful): every graph root any of its configuration files could
//!   name is looked at, so that a drop-in cannot move the store out of sight:
//!   `/var/lib/containers/storage`, and `graphroot` under `[storage]` of
//!   `/etc/containers/storage.conf`, `/usr/share/containers/storage.conf` and
//!   every `*.conf` in `/etc/containers/storage.conf.d/` and
//!   `/usr/share/containers/storage.conf.d/`. It has containers when, under
//!   any of them, `<graphroot>/<driver>-containers/containers.json` (any
//!   driver) holds a JSON array that is not empty.
//!
//! A state directory that is there but cannot be read, a setting that is not
//! an absolute path, and a `containers.json` that is not a JSON array are
//! "unknown". A store kept at a place named anywhere other than these (an environment variable such as `CONTAINERS_STORAGE_CONF`, a
//! rootless user's own) is not seen. All paths are under the tree the [`Fs`] is for.

use std::path::{Path, PathBuf};

use serde::de::IgnoredAny;

use super::fsx::{Fs, WalkError};
use super::reason;

/// The most bytes of a configuration file read.
const CONF_MAX: usize = 1024 * 1024;
/// The most bytes of one `containers.json` read.
const LIST_MAX: usize = 16 * 1024 * 1024;

/// Where the state of the two runtimes is looked for (all under the `Fs`).
pub(super) struct Places<'a> {
    /// Docker's default `daemon.json`, for `data-root`.
    pub daemon_json: &'a Path,
    /// Docker's data root when `daemon.json` does not set one.
    pub docker_root: &'a Path,
    /// Podman's `storage.conf` files, and the directories of its drop-ins
    /// (`*.conf`).
    pub storage_confs: &'a [PathBuf],
    pub storage_conf_dirs: &'a [PathBuf],
    /// Podman's graph root when `storage.conf` does not set one.
    pub podman_root: &'a Path,
    /// The most entries of a directory listed.
    pub max_entries: usize,
}

/// One store that holds containers, by its path. The walk to it follows no
/// link, so this is also the path the runtime itself reports for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Store {
    pub root: PathBuf,
}

impl Store {
    /// Whether `reported` (a runtime's own root directory) is this store.
    pub fn is(&self, reported: &Path) -> bool {
        self.root == reported
    }
}

/// Which stores hold containers: Docker's data root, and each Podman graph
/// root that does.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Stores {
    pub docker: Option<Store>,
    pub podman: Vec<Store>,
}

impl Stores {
    pub fn any(&self) -> bool {
        self.docker.is_some() || !self.podman.is_empty()
    }
}

fn unknown<T>() -> Result<T, &'static str> {
    Err(reason::MOUNTS_UNKNOWN)
}

/// What the two runtimes' state says. Anything unreadable is "unknown".
pub(super) fn find(fs: &Fs, places: &Places<'_>) -> Result<Stores, &'static str> {
    Ok(Stores {
        docker: docker_store(fs, places)?,
        podman: podman_stores(fs, places)?,
    })
}

fn docker_store(fs: &Fs, places: &Places<'_>) -> Result<Option<Store>, &'static str> {
    let root = match fs.read_config(places.daemon_json, CONF_MAX) {
        Ok(None) => places.docker_root.to_path_buf(),
        Ok(Some(data)) => match data_root(&data)? {
            Some(root) => root,
            None => places.docker_root.to_path_buf(),
        },
        Err(_) => return unknown(),
    };
    if fs
        .has_entry(&root.join("containers"))
        .or_else(|_| unknown())?
    {
        Ok(Some(Store { root }))
    } else {
        Ok(None)
    }
}

/// `data-root` of a `daemon.json`: None when it is not set.
fn data_root(data: &[u8]) -> Result<Option<PathBuf>, &'static str> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(data)
    else {
        return unknown();
    };
    match map.get("data-root") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.is_empty() => Ok(None),
        Some(serde_json::Value::String(s)) if s.starts_with('/') => Ok(Some(PathBuf::from(s))),
        Some(_) => unknown(),
    }
}

/// Every graph root Podman's configuration could name, and the default.
fn podman_roots(fs: &Fs, places: &Places<'_>) -> Result<Vec<PathBuf>, &'static str> {
    let mut files: Vec<PathBuf> = places.storage_confs.to_vec();
    for dir in places.storage_conf_dirs {
        let mut names = match fs.list_plain(dir, places.max_entries) {
            Ok(names) => names,
            Err(WalkError::Missing) => continue,
            Err(_) => return unknown(),
        };
        names.sort();
        for name in names {
            if name.to_str().is_some_and(|n| n.ends_with(".conf")) {
                files.push(dir.join(name));
            }
        }
    }
    let mut roots = vec![places.podman_root.to_path_buf()];
    for file in files {
        match fs.read_config(&file, CONF_MAX) {
            Ok(None) => {}
            Ok(Some(data)) => {
                if let Some(root) = graphroot(&data)? {
                    if !roots.contains(&root) {
                        roots.push(root);
                    }
                }
            }
            Err(_) => return unknown(),
        }
    }
    Ok(roots)
}

fn podman_stores(fs: &Fs, places: &Places<'_>) -> Result<Vec<Store>, &'static str> {
    let mut stores = Vec::new();
    for root in podman_roots(fs, places)? {
        if podman_store_has_containers(fs, &root, places.max_entries)? {
            stores.push(Store { root });
        }
    }
    Ok(stores)
}

fn podman_store_has_containers(
    fs: &Fs,
    root: &Path,
    max_entries: usize,
) -> Result<bool, &'static str> {
    let names = match fs.list_plain(root, max_entries) {
        Ok(names) => names,
        Err(WalkError::Missing) => return Ok(false),
        Err(_) => return unknown(),
    };
    for name in names {
        let Some(text) = name.to_str() else { continue };
        if !text.ends_with("-containers") {
            continue;
        }
        let file = root.join(text).join("containers.json");
        match fs.read_config(&file, LIST_MAX) {
            Ok(None) => {}
            Ok(Some(data)) => {
                let list: Vec<IgnoredAny> = match serde_json::from_slice(&data) {
                    Ok(list) => list,
                    Err(_) => return unknown(),
                };
                if !list.is_empty() {
                    return Ok(true);
                }
            }
            Err(_) => return unknown(),
        }
    }
    Ok(false)
}

/// `graphroot` under `[storage]` of a `storage.conf`: None when it is not
/// set. The file is TOML; only what this needs is read (section headers,
/// comments, and `key = "value"` or `key = 'value'` lines), and a value that
/// is anything else, or not an absolute path, cannot be judged.
fn graphroot(data: &[u8]) -> Result<Option<PathBuf>, &'static str> {
    let Ok(text) = std::str::from_utf8(data) else {
        return unknown();
    };
    let mut in_storage = false;
    let mut found: Option<PathBuf> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let Some(name) = header.split(']').next() else {
                return unknown();
            };
            in_storage = name.trim() == "storage";
            continue;
        }
        if !in_storage {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "graphroot" {
            continue;
        }
        let value = value.trim();
        let quote = match value.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => return unknown(),
        };
        let inner = &value[1..];
        let Some(end) = inner.find(quote) else {
            return unknown();
        };
        let (path, rest) = inner.split_at(end);
        let rest = rest[1..].trim();
        if (!rest.is_empty() && !rest.starts_with('#')) || path.contains('\\') {
            return unknown();
        }
        found = if path.is_empty() {
            None
        } else if path.starts_with('/') {
            Some(PathBuf::from(path))
        } else {
            return unknown();
        };
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uid() -> u32 {
        // SAFETY: no arguments, cannot fail.
        unsafe { libc::geteuid() }
    }

    fn tree() -> (tempfile::TempDir, Fs) {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        (d, Fs::new(root, uid()))
    }

    fn put(fs: &Fs, rel: &str, data: &str) {
        let path = fs.root().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    fn places() -> Places<'static> {
        Places {
            daemon_json: Path::new("/etc/docker/daemon.json"),
            docker_root: Path::new("/var/lib/docker"),
            // Leaked: a few paths per test, so that `Places` can be 'static.
            storage_confs: Box::leak(
                vec![
                    PathBuf::from("/etc/containers/storage.conf"),
                    PathBuf::from("/usr/share/containers/storage.conf"),
                ]
                .into_boxed_slice(),
            ),
            storage_conf_dirs: Box::leak(
                vec![
                    PathBuf::from("/etc/containers/storage.conf.d"),
                    PathBuf::from("/usr/share/containers/storage.conf.d"),
                ]
                .into_boxed_slice(),
            ),
            podman_root: Path::new("/var/lib/containers/storage"),
            max_entries: 1000,
        }
    }

    const LIST: &str = "overlay-containers/containers.json";
    const GRAPH: &str = "var/lib/containers/storage";

    #[test]
    fn a_host_with_no_state_has_no_containers() {
        let (_d, fs) = tree();
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
        // Empty directories too.
        std::fs::create_dir_all(fs.root().join("var/lib/docker/containers")).unwrap();
        std::fs::create_dir_all(fs.root().join(GRAPH).join("overlay-containers")).unwrap();
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
    }

    #[test]
    fn docker_has_containers_when_its_containers_directory_has_an_entry() {
        let (_d, fs) = tree();
        std::fs::create_dir_all(fs.root().join("var/lib/docker/containers/abc")).unwrap();
        assert_eq!(
            find(&fs, &places()),
            Ok(Stores {
                docker: Some(Store {
                    root: PathBuf::from("/var/lib/docker")
                }),
                podman: Vec::new()
            })
        );
    }

    #[test]
    fn docker_data_root_comes_from_daemon_json() {
        let (_d, fs) = tree();
        // Containers at the default place are not the ones when the file
        // names another root.
        std::fs::create_dir_all(fs.root().join("var/lib/docker/containers/abc")).unwrap();
        put(&fs, "etc/docker/daemon.json", r#"{"data-root":"/data/dk"}"#);
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
        std::fs::create_dir_all(fs.root().join("data/dk/containers/def")).unwrap();
        assert!(find(&fs, &places()).unwrap().docker.is_some());
        // A file that does not set it keeps the default.
        put(&fs, "etc/docker/daemon.json", r#"{"hosts":[]}"#);
        assert!(find(&fs, &places()).unwrap().docker.is_some());
    }

    #[test]
    fn a_docker_setting_that_cannot_be_judged_is_unknown() {
        for text in [
            "not json",
            "[]",
            r#"{"data-root":"relative/dir"}"#,
            r#"{"data-root":5}"#,
            r#"{"data-root":["/a"]}"#,
        ] {
            let (_d, fs) = tree();
            put(&fs, "etc/docker/daemon.json", text);
            assert_eq!(find(&fs, &places()), Err(reason::MOUNTS_UNKNOWN), "{text}");
        }
        // A containers path that is not a directory has no containers.
        let (_d, fs) = tree();
        put(&fs, "var/lib/docker/containers", "a file");
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
    }

    #[test]
    fn podman_has_containers_when_a_list_is_not_empty() {
        let (_d, fs) = tree();
        put(&fs, &format!("{GRAPH}/{LIST}"), "[]");
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
        put(&fs, &format!("{GRAPH}/{LIST}"), r#"[{"id":"a"}]"#);
        assert_eq!(
            find(&fs, &places()),
            Ok(Stores {
                docker: None,
                podman: vec![Store {
                    root: PathBuf::from(format!("/{GRAPH}"))
                }]
            })
        );
        // Any driver's directory counts.
        let (_d, fs) = tree();
        put(
            &fs,
            &format!("{GRAPH}/vfs-containers/containers.json"),
            "[1]",
        );
        assert!(!find(&fs, &places()).unwrap().podman.is_empty());
    }

    #[test]
    fn a_podman_list_that_is_not_an_array_is_unknown() {
        for text in ["", "garbled", "{}", "null", "[1,"] {
            let (_d, fs) = tree();
            put(&fs, &format!("{GRAPH}/{LIST}"), text);
            assert_eq!(find(&fs, &places()), Err(reason::MOUNTS_UNKNOWN), "{text}");
        }
    }

    #[test]
    fn podman_graphroot_comes_from_storage_conf() {
        let (_d, fs) = tree();
        let conf = "# comment\n[storage.options]\ngraphroot = \"/ignored\"\n\n[storage]\ndriver = \"overlay\"\ngraphroot = \"/data/pm\" # here\n";
        put(&fs, "etc/containers/storage.conf", conf);
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
        put(&fs, &format!("data/pm/{LIST}"), "[1]");
        assert!(!find(&fs, &places()).unwrap().podman.is_empty());
        // Single quotes.
        put(
            &fs,
            "etc/containers/storage.conf",
            "[storage]\ngraphroot = '/data/pm'\n",
        );
        assert!(!find(&fs, &places()).unwrap().podman.is_empty());
        // The `[storage.options]` key is not the graph root.
        put(&fs, &format!("ignored/{LIST}"), "[1]");
        put(&fs, &format!("data/pm/{LIST}"), "[]");
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
    }

    #[test]
    fn the_default_store_is_looked_at_whatever_a_file_names() {
        // A file that moves the graph root does not hide containers left in
        // the default store, nor an empty value.
        for conf in [
            "[storage]\ngraphroot = \"/data/pm\"\n",
            "[storage]\ngraphroot = \"\"\n",
        ] {
            let (_d, fs) = tree();
            put(&fs, &format!("{GRAPH}/{LIST}"), "[1]");
            put(&fs, "etc/containers/storage.conf", conf);
            assert!(!find(&fs, &places()).unwrap().podman.is_empty());
        }
    }

    #[test]
    fn a_graph_root_named_by_a_drop_in_or_the_vendor_file_is_looked_at() {
        for (file, root) in [
            ("etc/containers/storage.conf.d/10-data.conf", "/data/a"),
            ("usr/share/containers/storage.conf.d/50-x.conf", "/data/b"),
            ("usr/share/containers/storage.conf", "/data/c"),
        ] {
            let (_d, fs) = tree();
            put(&fs, file, &format!("[storage]\ngraphroot = \"{root}\"\n"));
            assert_eq!(find(&fs, &places()), Ok(Stores::default()));
            put(&fs, &format!("{}/{LIST}", &root[1..]), "[1]");
            assert!(!find(&fs, &places()).unwrap().podman.is_empty());
        }
        // Only `*.conf` drop-ins count, and a bad one cannot be judged.
        let (_d, fs) = tree();
        put(
            &fs,
            "etc/containers/storage.conf.d/notes.txt",
            "[storage]\ngraphroot = relative\n",
        );
        assert_eq!(find(&fs, &places()), Ok(Stores::default()));
        put(
            &fs,
            "etc/containers/storage.conf.d/20-bad.conf",
            "[storage]\ngraphroot = relative\n",
        );
        assert_eq!(find(&fs, &places()), Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn each_store_with_containers_is_named_by_its_path() {
        let (_d, fs) = tree();
        put(
            &fs,
            "etc/containers/storage.conf.d/10-data.conf",
            "[storage]\ngraphroot = \"/data/a\"\n",
        );
        put(&fs, &format!("{GRAPH}/{LIST}"), "[1]");
        put(&fs, &format!("data/a/{LIST}"), "[1]");
        put(&fs, "var/lib/docker/containers/abc/config.v2.json", "{}");
        let stores = find(&fs, &places()).unwrap();
        let docker = stores.docker.unwrap();
        assert!(docker.is(Path::new("/var/lib/docker")));
        assert!(!docker.is(Path::new("/data/a")));
        assert_eq!(stores.podman.len(), 2);
        assert!(stores.podman[0].is(Path::new(&format!("/{GRAPH}"))));
        assert!(stores.podman[1].is(Path::new("/data/a")));
        assert!(!stores.podman[1].is(Path::new(&format!("/{GRAPH}"))));
    }

    #[test]
    fn a_podman_setting_that_cannot_be_judged_is_unknown() {
        for text in [
            "[storage]\ngraphroot = relative\n",
            "[storage]\ngraphroot = \"relative/dir\"\n",
            "[storage]\ngraphroot = \"/a\" junk\n",
            "[storage]\ngraphroot = \"/a\\\\b\"\n",
            "[storage]\ngraphroot = \"/unterminated\n",
        ] {
            let (_d, fs) = tree();
            put(&fs, "etc/containers/storage.conf", text);
            assert_eq!(find(&fs, &places()), Err(reason::MOUNTS_UNKNOWN), "{text}");
        }
    }
}
