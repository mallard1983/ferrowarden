//! The system calls the command of a read may make: a list of what is
//! allowed, so a call that a later kernel adds is refused until someone has
//! looked at it.
//!
//! A refused call answers `ENOSYS`, as on a kernel without it, so a program
//! that can do without falls back (glibc does for `clone3`). A call by
//! another architecture's numbers ends the program.
//!
//! A power ([`Power`]) adds the few calls it is for: netlink sockets of the
//! protocols it names and no others, or three questions about the kernel log.
//!
//! Not on the list, and so out of reach: all other sockets, keyrings, `io_uring`,
//! `bpf`, `ptrace` and the memory of other processes, mounts, namespaces,
//! file handles, System V and POSIX shared memory, modules,
//! and every call that makes, changes or removes a file.

use libc::sock_filter;

use super::defn::Power;

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

// The offsets in `struct seccomp_data`. Both architectures are little-endian,
// so the low half of an argument comes first.
const AT_NR: u32 = 0;
const AT_ARCH: u32 = 4;
const AT_ARG0: u32 = 16;
const AT_ARG1: u32 = 24;
const AT_ARG2: u32 = 32;

const ALLOW: u32 = 0x7fff_0000;
const KILL_PROCESS: u32 = 0x8000_0000;
const NOT_THERE: u32 = 0x0005_0000 | libc::ENOSYS as u32;

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const IF_EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const IF_GE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const IF_ANY: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

/// Calls allowed with any arguments, on every architecture.
const CALLS: &[libc::c_long] = &[
    // Files that are open, and opening more: what can be opened is up to the
    // view and Landlock.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_preadv,
    libc::SYS_preadv2,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_lseek,
    libc::SYS_getdents64,
    libc::SYS_readlinkat,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_getcwd,
    libc::SYS_chdir,
    libc::SYS_fchdir,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_fcntl,
    libc::SYS_flock,
    libc::SYS_pipe2,
    libc::SYS_sendfile,
    libc::SYS_splice,
    libc::SYS_tee,
    libc::SYS_copy_file_range,
    libc::SYS_fadvise64,
    libc::SYS_readahead,
    libc::SYS_getxattr,
    libc::SYS_lgetxattr,
    libc::SYS_fgetxattr,
    libc::SYS_listxattr,
    libc::SYS_llistxattr,
    libc::SYS_flistxattr,
    libc::SYS_umask,
    // Waiting.
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_signalfd4,
    libc::SYS_timerfd_create,
    libc::SYS_timerfd_settime,
    libc::SYS_timerfd_gettime,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_inotify_rm_watch,
    libc::SYS_futex,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_restart_syscall,
    libc::SYS_sched_yield,
    // Memory.
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_membarrier,
    // Signals and timers, inside the view's own process namespace.
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_rt_sigpending,
    libc::SYS_sigaltstack,
    libc::SYS_kill,
    libc::SYS_tgkill,
    libc::SYS_tkill,
    libc::SYS_setitimer,
    libc::SYS_getitimer,
    libc::SYS_timer_create,
    libc::SYS_timer_settime,
    libc::SYS_timer_gettime,
    libc::SYS_timer_getoverrun,
    libc::SYS_timer_delete,
    // Processes of its own (`clone` is below).
    libc::SYS_execve,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_get_robust_list,
    libc::SYS_rseq,
    libc::SYS_setpgid,
    libc::SYS_getpgid,
    libc::SYS_setsid,
    libc::SYS_getsid,
    // What the process may know of itself and the machine.
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_gettid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_getgroups,
    libc::SYS_capget,
    libc::SYS_getrlimit,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    libc::SYS_getpriority,
    libc::SYS_times,
    libc::SYS_uname,
    libc::SYS_sysinfo,
    libc::SYS_getcpu,
    libc::SYS_sched_getaffinity,
    libc::SYS_gettimeofday,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_getrandom,
];

/// The older forms of some of them, which x86-64 alone has.
#[cfg(target_arch = "x86_64")]
const OLDER: &[libc::c_long] = &[
    libc::SYS_open,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_access,
    libc::SYS_readlink,
    libc::SYS_getdents,
    libc::SYS_pipe,
    libc::SYS_dup2,
    libc::SYS_poll,
    libc::SYS_select,
    libc::SYS_epoll_create,
    libc::SYS_epoll_wait,
    libc::SYS_eventfd,
    libc::SYS_signalfd,
    libc::SYS_inotify_init,
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_getpgrp,
    libc::SYS_alarm,
    libc::SYS_pause,
    libc::SYS_time,
    libc::SYS_arch_prctl,
];
#[cfg(not(target_arch = "x86_64"))]
const OLDER: &[libc::c_long] = &[];

/// Questions about a terminal or a pipe. The command has no terminal.
const IOCTLS: &[u32] = &[
    libc::TCGETS as u32,
    libc::TIOCGWINSZ as u32,
    libc::FIONREAD as u32,
];

/// What a process may ask or tell the kernel about itself.
const PRCTLS: &[u32] = &[
    libc::PR_SET_NAME as u32,
    libc::PR_GET_NAME as u32,
    libc::PR_GET_DUMPABLE as u32,
    libc::PR_GET_SECCOMP as u32,
    libc::PR_GET_NO_NEW_PRIVS as u32,
    libc::PR_CAPBSET_READ as u32,
    // `PR_SET_VMA`: glibc and musl name their memory with it.
    0x5356_4d41,
];

/// What a netlink socket is used with. The command has no other socket, and
/// cannot make one: every descriptor it did not open itself is closed.
const SOCKET_CALLS: &[libc::c_long] = &[
    libc::SYS_bind,
    libc::SYS_getsockname,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
];

/// Links, addresses and routes; and the sockets of the network.
const SOCKETS: &[u32] = &[libc::NETLINK_ROUTE as u32, libc::NETLINK_SOCK_DIAG as u32];

/// The rules; and the links, because `nft` looks up the names of interfaces.
/// Both are those of the call's own network.
const FIREWALL: &[u32] = &[libc::NETLINK_ROUTE as u32, libc::NETLINK_NETFILTER as u32];

/// What may be asked of the kernel log: to read all that is there, and two
/// sizes. The other actions take messages away from the host's logger (2),
/// clear the log (4, 5) or change what goes to the console (6 to 8).
const LOG_ACTIONS: &[u32] = &[3, 9, 10];

/// Every flag of `clone` that makes a namespace, but `CLONE_NEWTIME`, which
/// `clone` has no room for (it is a part of the exit signal there).
const NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

fn op(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Allows `call` when its argument at `offset` is one of `values`.
fn with_argument(out: &mut Vec<sock_filter>, call: libc::c_long, offset: u32, values: &[u32]) {
    // Skips the block: the load, two for each value, and the refusal.
    out.push(op(IF_EQ, call as u32, 0, 2 * values.len() as u8 + 2));
    out.push(op(LOAD, offset, 0, 0));
    for value in values {
        out.push(op(IF_EQ, *value, 0, 1));
        out.push(op(RETURN, ALLOW, 0, 0));
    }
    out.push(op(RETURN, NOT_THERE, 0, 0));
}

/// Allows `socket` for netlink with one of `protocols`.
fn netlink(out: &mut Vec<sock_filter>, protocols: &[u32]) {
    let refusal = 2 * protocols.len() as u8;
    out.push(op(IF_EQ, libc::SYS_socket as u32, 0, refusal + 4));
    out.push(op(LOAD, AT_ARG0, 0, 0));
    out.push(op(IF_EQ, libc::AF_NETLINK as u32, 0, refusal + 1));
    out.push(op(LOAD, AT_ARG2, 0, 0));
    for protocol in protocols {
        out.push(op(IF_EQ, *protocol, 0, 1));
        out.push(op(RETURN, ALLOW, 0, 0));
    }
    out.push(op(RETURN, NOT_THERE, 0, 0));
}

/// The filter of a command with `power`.
pub(crate) fn filter(power: Option<Power>) -> Vec<sock_filter> {
    let mut out = vec![
        op(LOAD, AT_ARCH, 0, 0),
        op(IF_EQ, ARCH, 1, 0),
        op(RETURN, KILL_PROCESS, 0, 0),
        op(LOAD, AT_NR, 0, 0),
        // The x32 numbers of x86-64. No call of either architecture is as
        // high.
        op(IF_GE, 0x4000_0000, 0, 1),
        op(RETURN, KILL_PROCESS, 0, 0),
    ];
    let protocols = match power {
        Some(Power::Sockets) => SOCKETS,
        Some(Power::Firewall) => FIREWALL,
        Some(Power::KernelLog) | None => &[],
    };
    let more = if protocols.is_empty() {
        &[]
    } else {
        SOCKET_CALLS
    };
    for call in CALLS.iter().chain(OLDER).chain(more) {
        out.push(op(IF_EQ, *call as u32, 0, 1));
        out.push(op(RETURN, ALLOW, 0, 0));
    }
    with_argument(&mut out, libc::SYS_ioctl, AT_ARG1, IOCTLS);
    with_argument(&mut out, libc::SYS_prctl, AT_ARG0, PRCTLS);
    if !protocols.is_empty() {
        netlink(&mut out, protocols);
    }
    if power == Some(Power::KernelLog) {
        with_argument(&mut out, libc::SYS_syslog, AT_ARG0, LOG_ACTIONS);
    }
    // `clone`, for a new process or thread in the same namespaces.
    out.push(op(IF_EQ, libc::SYS_clone as u32, 0, 3));
    out.push(op(LOAD, AT_ARG0, 0, 0));
    out.push(op(IF_ANY, NAMESPACES, 1, 0));
    out.push(op(RETURN, ALLOW, 0, 0));
    out.push(op(RETURN, NOT_THERE, 0, 0));
    out
}

/// Puts the calling process, which has `no_new_privs`, under `filter`.
pub(crate) fn enter(filter: &[sock_filter]) -> Result<(), i32> {
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(|_| libc::E2BIG)?,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `program` points to `filter`, which outlives the call; the
    // kernel only reads it.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program as *const libc::sock_fprog,
            0,
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(crate::install::fsx::errno())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the filter answers: the few instructions it uses, interpreted.
    fn answer(filter: &[sock_filter], arch: u32, nr: libc::c_long, args: [u32; 3]) -> u32 {
        let mut a = 0;
        let mut pc = 0;
        loop {
            let i = &filter[pc];
            pc += 1;
            let skip = |taken: bool| usize::from(if taken { i.jt } else { i.jf });
            match i.code {
                LOAD => {
                    a = match i.k {
                        AT_NR => nr as u32,
                        AT_ARCH => arch,
                        AT_ARG0 => args[0],
                        AT_ARG1 => args[1],
                        AT_ARG2 => args[2],
                        other => panic!("a load of offset {other}"),
                    }
                }
                IF_EQ => pc += skip(a == i.k),
                IF_GE => pc += skip(a >= i.k),
                IF_ANY => pc += skip(a & i.k != 0),
                RETURN => return i.k,
                other => panic!("an unknown instruction {other}"),
            }
        }
    }

    fn here(nr: libc::c_long, args: [u32; 2]) -> u32 {
        answer(&filter(None), ARCH, nr, [args[0], args[1], 0])
    }

    const POWERS: [Option<Power>; 4] = [
        None,
        Some(Power::Sockets),
        Some(Power::KernelLog),
        Some(Power::Firewall),
    ];

    #[test]
    fn every_listed_call_is_allowed_and_no_other() {
        let listed: Vec<libc::c_long> = CALLS.iter().chain(OLDER).copied().collect();
        for nr in 0..1000 {
            let by_argument = [libc::SYS_ioctl, libc::SYS_prctl, libc::SYS_clone];
            if by_argument.contains(&nr) {
                continue;
            }
            let want = if listed.contains(&nr) {
                ALLOW
            } else {
                NOT_THERE
            };
            assert_eq!(here(nr, [0, 0]), want, "call {nr}");
        }
    }

    #[test]
    fn what_must_never_be_listed() {
        for nr in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_io_uring_setup,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_getfd,
            libc::SYS_kcmp,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_mount_setattr,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_clone3,
            libc::SYS_name_to_handle_at,
            libc::SYS_open_by_handle_at,
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_msgget,
            libc::SYS_mq_open,
            libc::SYS_syslog,
            libc::SYS_init_module,
            libc::SYS_kexec_load,
            libc::SYS_mknodat,
            libc::SYS_linkat,
            libc::SYS_unlinkat,
            libc::SYS_renameat2,
            libc::SYS_fchmod,
            libc::SYS_fchown,
            libc::SYS_truncate,
            libc::SYS_execveat,
            libc::SYS_memfd_create,
            libc::SYS_userfaultfd,
            libc::SYS_seccomp,
        ] {
            for power in POWERS {
                // These two are judged by their arguments.
                let mine = match power {
                    Some(Power::KernelLog) => nr == libc::SYS_syslog,
                    // `connect` stays out, though a netlink socket has it.
                    Some(_) => nr == libc::SYS_socket,
                    None => false,
                };
                if !mine {
                    let got = answer(&filter(power), ARCH, nr, [0; 3]);
                    assert_eq!(got, NOT_THERE, "call {nr} with {power:?}");
                }
            }
        }
    }

    /// What each power allows, and that it allows nothing else that the plain
    /// view does not.
    #[test]
    fn a_power_adds_its_own_calls_alone() {
        for power in POWERS {
            let f = filter(power);
            let protocols: &[u32] = match power {
                Some(Power::Sockets) => &[0, 4],
                Some(Power::Firewall) => &[0, 12],
                _ => &[],
            };
            for family in 0..50 {
                for protocol in 0..40 {
                    let netlink = family == libc::AF_NETLINK as u32;
                    let want = netlink && protocols.contains(&protocol);
                    for kind in [libc::SOCK_RAW, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC] {
                        let args = [family, kind as u32, protocol];
                        let got = answer(&f, ARCH, libc::SYS_socket, args) == ALLOW;
                        assert_eq!(got, want, "{power:?}: {args:?}");
                    }
                }
            }
            for action in 0..20 {
                let want = power == Some(Power::KernelLog) && [3, 9, 10].contains(&action);
                let got = answer(&f, ARCH, libc::SYS_syslog, [action, 0, 0]) == ALLOW;
                assert_eq!(got, want, "{power:?}: the log, {action}");
            }
            for nr in 0..1000 {
                if [libc::SYS_socket, libc::SYS_syslog].contains(&nr) {
                    continue;
                }
                let added = !protocols.is_empty() && SOCKET_CALLS.contains(&nr);
                let want = if added { ALLOW } else { here(nr, [0, 0]) };
                assert_eq!(answer(&f, ARCH, nr, [0; 3]), want, "{power:?}: call {nr}");
            }
        }
    }

    #[test]
    fn calls_judged_by_an_argument() {
        for ok in IOCTLS {
            assert_eq!(here(libc::SYS_ioctl, [0, *ok]), ALLOW);
        }
        // TIOCSTI puts input into a terminal.
        assert_eq!(here(libc::SYS_ioctl, [0, libc::TIOCSTI as u32]), NOT_THERE);
        assert_eq!(here(libc::SYS_prctl, [libc::PR_SET_NAME as u32, 0]), ALLOW);
        for bad in [
            libc::PR_SET_DUMPABLE,
            libc::PR_SET_PTRACER,
            libc::PR_CAP_AMBIENT,
        ] {
            assert_eq!(here(libc::SYS_prctl, [bad as u32, 0]), NOT_THERE);
        }
        let thread = (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u32;
        assert_eq!(here(libc::SYS_clone, [thread, 0]), ALLOW);
        assert_eq!(here(libc::SYS_clone, [libc::SIGCHLD as u32, 0]), ALLOW);
        for flag in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
        ] {
            let flags = (flag | libc::SIGCHLD) as u32;
            assert_eq!(here(libc::SYS_clone, [flags, 0]), NOT_THERE);
        }
    }

    #[test]
    fn other_numbers_end_the_program() {
        let f = filter(None);
        assert_eq!(
            answer(&f, 0x4000_0003, libc::SYS_read, [0; 3]),
            KILL_PROCESS
        );
        assert_eq!(
            answer(&f, ARCH, 0x4000_0000 + libc::SYS_read, [0; 3]),
            KILL_PROCESS
        );
    }
}
