//! Environment names the wrapper refuses in a request. Plain data and one
//! function, with no dependency on the rest of the wrapper, so the server
//! crate's tests can include this file and pin the lists to
//! `ssh::profiles` (src/ssh/tests.rs): the wrapper cannot import that module,
//! and a drift between the two lists would let a name through on one side.

// Only the Linux wrapper uses it; other builds are a stub, and the server's
// tests use the lists but not every item.
#![allow(dead_code)]

/// Names the wrapper sets itself, after clearing the environment. A request
/// may not set them: the run's `PATH`, `HOME`, `USER` and `LOGNAME` are the
/// wrapper's, never the profile's. (`LANG` is set to `C.UTF-8` only when the
/// request does not set it: a locale is the profile's to choose.)
pub const WRAPPER_SET: &[&str] = &["PATH", "HOME", "USER", "LOGNAME"];

/// A copy of `ssh::profiles::REFUSED_NAMES`: variables that make a program run
/// other code or change what it loads. Ferrowarden refuses them when a
/// profile is saved; the wrapper refuses them again, because it must not
/// depend on every sender being a current Ferrowarden.
pub const REFUSED_NAMES: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "NODE_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "LESSOPEN",
    "LESSCLOSE",
    "SSH_AUTH_SOCK",
    "HOME",
    "TMPDIR",
    "TF_DATA_DIR",
    "USER",
    "LOGNAME",
    // A container runtime's address: the wrapper checks the runtimes the run
    // user can reach at their fixed sockets, so a run must not be pointed at
    // another one (docs/design/ssh-v0.5.0.md, "The hard gate").
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "CONTAINER_HOST",
    "CONTAINER_CONNECTION",
    "CONTAINERD_ADDRESS",
];

/// A copy of `ssh::profiles::REFUSED_PREFIXES`.
pub const REFUSED_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "TF_CLI_ARGS"];

/// True when a request may not set this name: one the wrapper sets, or one of
/// the refused names and prefixes. The comparison ignores case, as the
/// profiles module's does, so `path` and `Ld_Preload` are refused too.
pub fn is_refused_name(name: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    let is = |s: &&str| s.as_bytes() == upper.as_slice();
    WRAPPER_SET.iter().any(is)
        || REFUSED_NAMES.iter().any(is)
        || REFUSED_PREFIXES
            .iter()
            .any(|p| upper.starts_with(p.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wrapper_refuses_what_it_sets_and_what_is_dangerous() {
        for name in [
            "PATH",
            "path",
            "HOME",
            "USER",
            "LOGNAME",
            "LD_PRELOAD",
            "ld_library_path",
            "GIT_CONFIG_COUNT",
            "BASH_FUNC_x%%",
            "BASH_ENV",
            "SSH_AUTH_SOCK",
            "TMPDIR",
            "TF_DATA_DIR",
            "TF_CLI_ARGS_init",
        ] {
            assert!(is_refused_name(name.as_bytes()), "{name}");
        }
        for name in [
            "API_KEY",
            "TOKEN",
            "GIT_TERMINAL_PROMPT",
            "LDAP_URI",
            "X",
            "TF_LOG",
        ] {
            assert!(!is_refused_name(name.as_bytes()), "{name}");
        }
    }
}
