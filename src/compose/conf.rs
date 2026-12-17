//! The registration of a project, `/etc/ferrowarden-exec/compose/<project>.conf`.
//!
//! The registration names every file Compose may read and every place a
//! service may bind-mount, so the caller of `ferrowarden-compose` can name
//! a project and nothing else (docs/design/ssh-v0.5.0.md, "Runtime access is
//! root on its host"). It is read at every call.
//!
//! One directive per line, in the grammar of the installer's own file
//! (`install/hostconf.rs`): a comment is a line whose first non-blank
//! character is `#`; blank lines are ignored; a `#` anywhere else, and
//! anything not understood, is an error, not a guess at what was meant.
//!
//! ```text
//! target <name>          1 or more, each once
//! write-user <user>      0 or 1
//! directory <abs path>   exactly 1: the project directory
//! compose <abs path>     exactly 1
//! include <abs path>     0 or more: another compose file (include or extends)
//! env <abs path>         0 or more: .env or an env_file
//! file <abs path>        0 or more: the source of a secret or config
//! root <abs path>        0 or more: where a bind source may lie; none given = the project directory
//! data <abs path>        0 or more: a directory of service data; also a root; its tree is not walked
//! ```
//!
//! What it must satisfy, each failure being the same refusal:
//! * every path is one a ticket may name (`crate::ticket::valid_path`), with
//!   no control character;
//! * `directory`, every `root` and every `data` are unrelated to a system
//!   directory (`hostconf::forbidden_root`);
//! * `compose`, `include`, `env` and `file` lie strictly under `directory`,
//!   and no path is named twice among them;
//! * no `data` directory is related to one of those inputs (the same path,
//!   above it or under it): a data tree is writable by a service, so it may
//!   not hold a file the project is made of;
//! * `write-user` is not `root`;
//! * the project's name is a valid one and says nothing of Ferrowarden, its
//!   vault or its secret store, so a project cannot pass for them.

use crate::compose_ticket::valid_project;
use crate::install::hostconf::{forbidden_root, name_ok, related, MAX_CONF};
use crate::ticket::{valid_path, MAX_GROUP, MAX_TARGET};

/// The most bytes of the file: the installer's limit.
pub(crate) const MAX_REGISTRATION: usize = MAX_CONF;

/// Words a project's name may not contain, so no project can be mistaken for
/// Ferrowarden or for the stores of its secrets.
const FORBIDDEN_WORDS: &[&str] = &["ferrowarden", "vaultwarden", "openbao", "bao", "vault"];

/// What an input file of the project is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputKind {
    /// The compose file.
    Compose,
    /// A compose file it includes or extends.
    Include,
    /// `.env` or an `env_file`.
    Env,
    /// The source of a secret or config.
    File,
}

/// A parsed registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registration {
    pub project: String,
    pub targets: Vec<String>,
    pub write_user: Option<String>,
    pub directory: String,
    pub compose: String,
    pub includes: Vec<String>,
    pub envs: Vec<String>,
    pub files: Vec<String>,
    /// The `root` lines only: see [`Registration::roots`] for the roots in
    /// force.
    pub bind_roots: Vec<String>,
    pub data: Vec<String>,
}

/// A path as the file may name it: one a ticket may name, and with no control
/// character (a line cannot hold a newline, but `\r` or `\x1b` it can).
fn path_ok(p: &str) -> bool {
    valid_path(p) && !p.chars().any(char::is_control)
}

/// Whether `p` lies strictly under `dir`. Both are valid paths.
fn strictly_under(p: &str, dir: &str) -> bool {
    p.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// Sets `slot` once.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), ()> {
    if slot.replace(value).is_some() {
        return Err(());
    }
    Ok(())
}

impl Registration {
    /// Parses the file of `project`. `Err` carries nothing: any fault is the
    /// same refusal.
    pub(crate) fn parse(project: &str, text: &str) -> Result<Registration, ()> {
        if text.len() > MAX_REGISTRATION
            || !valid_project(project)
            || FORBIDDEN_WORDS.iter().any(|w| project.contains(w))
        {
            return Err(());
        }
        let mut targets: Vec<String> = Vec::new();
        let mut write_user = None;
        let mut directory = None;
        let mut compose = None;
        let mut includes = Vec::new();
        let mut envs = Vec::new();
        let mut files = Vec::new();
        let mut bind_roots = Vec::new();
        let mut data = Vec::new();

        for raw in text.lines() {
            if raw.trim_start().starts_with('#') {
                continue;
            }
            // Not a comment line: a `#` here is not understood, so it is
            // refused.
            if raw.contains('#') {
                return Err(());
            }
            let words: Vec<&str> = raw.split_whitespace().collect();
            let path = |p: &&str| -> Result<String, ()> {
                if path_ok(p) {
                    Ok((*p).to_owned())
                } else {
                    Err(())
                }
            };
            match words.as_slice() {
                [] => {}
                ["target", name] => {
                    if !name_ok(name, MAX_TARGET) || targets.iter().any(|t| t == name) {
                        return Err(());
                    }
                    targets.push((*name).to_owned());
                }
                ["write-user", user] => {
                    if !name_ok(user, MAX_GROUP) || *user == "root" {
                        return Err(());
                    }
                    once(&mut write_user, (*user).to_owned())?;
                }
                ["directory", p] => once(&mut directory, path(p)?)?,
                ["compose", p] => once(&mut compose, path(p)?)?,
                ["include", p] => includes.push(path(p)?),
                ["env", p] => envs.push(path(p)?),
                ["file", p] => files.push(path(p)?),
                ["root", p] => bind_roots.push(path(p)?),
                ["data", p] => data.push(path(p)?),
                _ => return Err(()),
            }
        }

        let reg = Registration {
            project: project.to_owned(),
            targets,
            write_user,
            directory: directory.ok_or(())?,
            compose: compose.ok_or(())?,
            includes,
            envs,
            files,
            bind_roots,
            data,
        };
        reg.check()?;
        Ok(reg)
    }

    /// The rules that look at more than one line.
    fn check(&self) -> Result<(), ()> {
        if self.targets.is_empty() {
            return Err(());
        }
        let places = std::iter::once(&self.directory)
            .chain(&self.bind_roots)
            .chain(&self.data);
        for p in places {
            if forbidden_root(p) {
                return Err(());
            }
        }
        // A place named twice among the roots and the data.
        let mut bind: Vec<&String> = self.bind_roots.iter().chain(&self.data).collect();
        bind.sort();
        if bind.windows(2).any(|w| w[0] == w[1]) {
            return Err(());
        }
        // The inputs: under the directory, each once.
        let inputs: Vec<&str> = self.inputs().map(|(_, p)| p).collect();
        for (i, p) in inputs.iter().enumerate() {
            if !strictly_under(p, &self.directory) || inputs[..i].contains(p) {
                return Err(());
            }
        }
        // A data tree is writable by a service: nothing the project is made
        // of may be in it, hold it, or be it.
        for d in &self.data {
            if inputs.iter().any(|p| related(p, d)) {
                return Err(());
            }
        }
        Ok(())
    }

    /// Every input file of the project with what it is, the compose file
    /// first.
    pub(crate) fn inputs(&self) -> impl Iterator<Item = (InputKind, &str)> {
        std::iter::once((InputKind::Compose, self.compose.as_str()))
            .chain(
                self.includes
                    .iter()
                    .map(|p| (InputKind::Include, p.as_str())),
            )
            .chain(self.envs.iter().map(|p| (InputKind::Env, p.as_str())))
            .chain(self.files.iter().map(|p| (InputKind::File, p.as_str())))
    }

    /// Where a bind source may lie: the `root` lines, or the project
    /// directory when there are none, and every `data` directory.
    pub(crate) fn roots(&self) -> Vec<&str> {
        let mut roots: Vec<&str> = if self.bind_roots.is_empty() {
            vec![self.directory.as_str()]
        } else {
            self.bind_roots.iter().map(String::as_str).collect()
        };
        roots.extend(self.data.iter().map(String::as_str));
        roots
    }

    /// Whether `target` is one of the targets the project serves.
    pub(crate) fn serves(&self, target: &str) -> bool {
        self.targets.iter().any(|t| t == target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = "\
# the app
target host-a
target host-b
write-user fwdeploy
directory /srv/app
compose /srv/app/compose.yaml
include /srv/app/db/compose.yaml
include /srv/app/web/compose.yaml
env /srv/app/.env
env /srv/app/web/web.env
file /srv/app/secrets/db_password
file /srv/app/conf/nginx.conf
root /srv/app/public
root /srv/shared
data /srv/data/app
data /srv/data/db
";

    fn minimal(extra: &str) -> String {
        format!("target t\ndirectory /srv/app\ncompose /srv/app/compose.yaml\n{extra}")
    }

    #[test]
    fn parses_every_directive() {
        let r = Registration::parse("app", FULL).unwrap();
        assert_eq!(r.project, "app");
        assert_eq!(r.targets, ["host-a", "host-b"]);
        assert_eq!(r.write_user.as_deref(), Some("fwdeploy"));
        assert_eq!(r.directory, "/srv/app");
        assert_eq!(r.compose, "/srv/app/compose.yaml");
        assert_eq!(
            r.includes,
            ["/srv/app/db/compose.yaml", "/srv/app/web/compose.yaml"]
        );
        assert_eq!(r.envs, ["/srv/app/.env", "/srv/app/web/web.env"]);
        assert_eq!(
            r.files,
            ["/srv/app/secrets/db_password", "/srv/app/conf/nginx.conf"]
        );
        assert_eq!(r.bind_roots, ["/srv/app/public", "/srv/shared"]);
        assert_eq!(r.data, ["/srv/data/app", "/srv/data/db"]);
        assert!(r.serves("host-b"));
        assert!(!r.serves("host-c"));
    }

    #[test]
    fn inputs_have_their_kinds_in_order() {
        let r = Registration::parse("app", FULL).unwrap();
        let got: Vec<(InputKind, &str)> = r.inputs().collect();
        assert_eq!(
            got,
            [
                (InputKind::Compose, "/srv/app/compose.yaml"),
                (InputKind::Include, "/srv/app/db/compose.yaml"),
                (InputKind::Include, "/srv/app/web/compose.yaml"),
                (InputKind::Env, "/srv/app/.env"),
                (InputKind::Env, "/srv/app/web/web.env"),
                (InputKind::File, "/srv/app/secrets/db_password"),
                (InputKind::File, "/srv/app/conf/nginx.conf"),
            ]
        );
    }

    #[test]
    fn roots_are_the_roots_or_the_directory_and_the_data() {
        let r = Registration::parse("app", FULL).unwrap();
        assert_eq!(
            r.roots(),
            [
                "/srv/app/public",
                "/srv/shared",
                "/srv/data/app",
                "/srv/data/db"
            ]
        );
        let r = Registration::parse("app", &minimal("")).unwrap();
        assert_eq!(r.roots(), ["/srv/app"]);
        assert_eq!(r.inputs().count(), 1);
        assert_eq!(r.write_user, None);
        let r = Registration::parse("app", &minimal("data /srv/data/app\n")).unwrap();
        assert_eq!(r.roots(), ["/srv/app", "/srv/data/app"]);
        let r = Registration::parse("app", &minimal("root /srv/x\n")).unwrap();
        assert_eq!(r.roots(), ["/srv/x"]);
    }

    #[test]
    fn comments_and_blank_lines_are_fine_only_as_whole_lines() {
        let ok = format!(
            "\n   # indented\n\t#\n\n{}",
            minimal("  env   /srv/app/.env  \n")
        );
        assert!(Registration::parse("app", &ok).is_ok());
        for bad in [
            minimal("env /srv/app/.env # trailing\n"),
            minimal("env /srv/app/.env#x\n"),
            minimal("env /srv/app/a#b\n"),
            "target t#\ndirectory /srv/app\ncompose /srv/app/c.yaml\n".to_owned(),
        ] {
            assert!(Registration::parse("app", &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_required_lines_are_required_once() {
        for bad in [
            "",
            "# only a comment\n",
            "directory /srv/app\ncompose /srv/app/c.yaml\n",
            "target t\ncompose /srv/app/c.yaml\n",
            "target t\ndirectory /srv/app\n",
            "target t\ntarget t\ndirectory /srv/app\ncompose /srv/app/c.yaml\n",
            "target t\ndirectory /srv/app\ndirectory /srv/app\ncompose /srv/app/c.yaml\n",
            "target t\ndirectory /srv/app\ncompose /srv/app/c.yaml\ncompose /srv/app/d.yaml\n",
            "target t\nwrite-user a\nwrite-user b\ndirectory /srv/app\ncompose /srv/app/c.yaml\n",
        ] {
            assert!(Registration::parse("app", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn anything_not_understood_is_refused() {
        for extra in [
            "bogus line\n",
            "Target u\n",
            "target\n",
            "target a b\n",
            "target a:b\n",
            "write-user\n",
            "write-user a b\n",
            "write-user a:b\n",
            "include\n",
            "include /srv/app/a /srv/app/b\n",
            "env\n",
            "file\n",
            "root\n",
            "data\n",
            "root /srv/x extra\n",
            "data /srv/x extra\n",
            "include relative.yaml\n",
            "env ./x\n",
            "env /srv/app/\n",
            "env /srv/app/a/../b\n",
            "env /srv/app//b\n",
            "env /srv/app/a\x01b\n",
            "env /srv/app/a\x1bb\n",
            "root relative\n",
            "data /\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_err(),
                "{extra:?}"
            );
        }
        // A control character in a name.
        assert!(Registration::parse("app", &minimal("target a\x07b\n")).is_err());
        // The directive's word is exact.
        assert!(Registration::parse("app", &minimal("ENV /srv/app/.env\n")).is_err());
    }

    #[test]
    fn the_name_lengths_are_bounded() {
        let long_target = "t".repeat(MAX_TARGET + 1);
        assert!(Registration::parse("app", &minimal(&format!("target {long_target}\n"))).is_err());
        let ok_target = "t".repeat(MAX_TARGET);
        assert!(Registration::parse("app", &minimal(&format!("target {ok_target}\n"))).is_ok());
        let long_user = "u".repeat(MAX_GROUP + 1);
        assert!(
            Registration::parse("app", &minimal(&format!("write-user {long_user}\n"))).is_err()
        );
        let ok_user = "u".repeat(MAX_GROUP);
        assert!(Registration::parse("app", &minimal(&format!("write-user {ok_user}\n"))).is_ok());
    }

    #[test]
    fn the_write_user_is_not_root() {
        assert!(Registration::parse("app", &minimal("write-user root\n")).is_err());
        assert!(Registration::parse("app", &minimal("write-user deploy\n")).is_ok());
    }

    #[test]
    fn the_file_is_bounded() {
        let mut text = minimal("");
        text.push_str(&format!("# {}\n", "x".repeat(MAX_REGISTRATION)));
        assert!(Registration::parse("app", &text).is_err());
    }

    #[test]
    fn project_names() {
        let t = minimal("");
        for ok in ["app", "my-app", "a1", "web-2"] {
            assert!(Registration::parse(ok, &t).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "App",
            "a_b",
            "-a",
            "a-",
            "a/b",
            "..",
            "a b",
            "a\n",
            // Words that name Ferrowarden or its stores, anywhere in it.
            "ferrowarden",
            "my-ferrowarden",
            "ferrowarden-app",
            "vault",
            "myvault",
            "vault-app",
            "vaultwarden",
            "openbao",
            "bao",
            "baos",
            "my-bao",
            "a-vault-b",
            "openbao-prod",
        ] {
            assert!(Registration::parse(bad, &t).is_err(), "{bad:?}");
        }
        // Close, but not those words.
        for ok in ["ba", "bo", "vaul", "fw", "ferro", "warden", "open"] {
            assert!(Registration::parse(ok, &t).is_ok(), "{ok}");
        }
    }

    #[test]
    fn places_may_not_be_system_directories() {
        for place in [
            "/",
            "/etc",
            "/etc/app",
            "/usr",
            "/usr/local/app",
            "/var",
            "/var/lib/app",
            "/home",
            "/home/me",
            "/opt",
            "/opt/app",
            "/root",
            "/run",
            "/sys",
            "/proc",
            "/dev",
            "/boot",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
        ] {
            // As the directory (with a compose file under it).
            let as_dir = format!("target t\ndirectory {place}\ncompose {place}/c.yaml\n");
            assert!(
                Registration::parse("app", &as_dir).is_err(),
                "directory {place}"
            );
            for kind in ["root", "data"] {
                let t = minimal(&format!("{kind} {place}\n"));
                assert!(Registration::parse("app", &t).is_err(), "{kind} {place}");
            }
        }
        // A neighbour by name is not a system directory.
        for place in [
            "/srv/etc", "/data", "/mnt/usr", "/etcx", "/varnish", "/homes",
        ] {
            let t = format!("target t\ndirectory {place}\ncompose {place}/c.yaml\nroot {place}/r\ndata {place}/d\n");
            assert!(Registration::parse("app", &t).is_ok(), "{place}");
        }
    }

    #[test]
    fn inputs_must_lie_strictly_under_the_directory() {
        for extra in [
            "include /srv/other/compose.yaml\n",
            "env /srv/appx/.env\n",
            "file /srv/app\n",
            "env /srv\n",
            "env /srv/app\n",
            "file /etc/shadow\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_err(),
                "{extra:?}"
            );
        }
        let t = "target t\ndirectory /srv/app\ncompose /srv/other/c.yaml\n";
        assert!(Registration::parse("app", t).is_err());
        let t = "target t\ndirectory /srv/app\ncompose /srv/app\n";
        assert!(Registration::parse("app", t).is_err());
        assert!(Registration::parse("app", &minimal("env /srv/app/a/b/c/.env\n")).is_ok());
    }

    #[test]
    fn no_input_is_named_twice() {
        for extra in [
            "include /srv/app/compose.yaml\n",
            "env /srv/app/compose.yaml\n",
            "file /srv/app/compose.yaml\n",
            "include /srv/app/a.yaml\ninclude /srv/app/a.yaml\n",
            "env /srv/app/.env\nfile /srv/app/.env\n",
            "env /srv/app/.env\nenv /srv/app/.env\n",
            "include /srv/app/x\nfile /srv/app/x\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_err(),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn roots_and_data_are_not_named_twice() {
        for extra in [
            "root /srv/x\nroot /srv/x\n",
            "data /srv/x\ndata /srv/x\n",
            "root /srv/x\ndata /srv/x\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_err(),
                "{extra:?}"
            );
        }
        // Related, but not the same, is allowed.
        assert!(Registration::parse("app", &minimal("root /srv/x\ndata /srv/x/y\n")).is_ok());
    }

    #[test]
    fn a_data_tree_may_not_hold_an_input_or_lie_in_one() {
        // At, above or under an input of any kind.
        for extra in [
            "data /srv/app\n",
            "data /srv/app/compose.yaml\n",
            "data /srv/app/compose.yaml/sub\n",
            "env /srv/app/data/.env\ndata /srv/app/data\n",
            "env /srv/app/data/x/.env\ndata /srv/app/data\n",
            "file /srv/app/s/key\ndata /srv/app/s/key\n",
            "include /srv/app/d/c.yaml\ndata /srv/app/d\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_err(),
                "{extra:?}"
            );
        }
        // Beside an input, even a neighbour by name, is fine.
        for extra in [
            "data /srv/app/data\n",
            "env /srv/app/data2/.env\ndata /srv/app/data\n",
            "env /srv/app/.env\ndata /srv/app/.env-data\n",
            "data /srv/data/app\n",
            "data /srv/app/compose.yaml.d\n",
        ] {
            assert!(
                Registration::parse("app", &minimal(extra)).is_ok(),
                "{extra:?}"
            );
        }
    }
}
