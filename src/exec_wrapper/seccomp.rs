//! The system calls no process of a run may make on a process outside it.
//!
//! The run's program has the user of its wrapper and of the `sshd` process
//! that serves the login, and the kernel lets a process change the limits and
//! the scheduling of another one of its user. The Landlock signal scope
//! ([`super::confine`]) does not cover that: a run that lowers the wrapper's
//! `RLIMIT_CPU` has the kernel kill it, one that lowers `RLIMIT_NOFILE` blinds
//! its sweep, and one that gives it the idle class slows it as it likes. So
//! every process of a run has this filter, which is inherited and cannot be
//! taken off. It refuses, with `EPERM`:
//!
//! * `prlimit64` that sets a limit of any process but the caller (reading one
//!   is allowed);
//! * `sched_setscheduler`, `sched_setparam`, `sched_setattr` and
//!   `sched_setaffinity` on any process or thread but the caller;
//! * `setpriority` and `ioprio_set` on anything but the caller or the caller's
//!   own process group, which is always of the run. The form for all processes
//!   of a user is refused whole: the wrapper is one of them.
//!
//! A filter sees the numbers of a call and not whose they are. "The caller" is
//! therefore the pid 0: a process that names itself or its child by pid is
//! refused too. The C libraries and Go pass 0 for a process's own limits.
//!
//! Everything else is allowed. The other calls that reach into a process of
//! the same user ask for the right to trace it, which the kernel denies for a
//! process outside the run (docs/ferrowarden-exec.md, "No change to a process
//! outside the run").
//!
//! 32-bit programs are held to the same by their own numbers. A call by the
//! numbers of any other architecture ends the program.

use libc::sock_filter;

// The offsets in `struct seccomp_data`. Both architectures are little-endian,
// so the low half of an argument comes first.
const AT_NR: u32 = 0;
const AT_ARCH: u32 = 4;
const AT_ARG0: u32 = 16;
const AT_ARG1: u32 = 24;
const AT_ARG2: u32 = 32;

const ALLOW: u32 = 0x7fff_0000;
const KILL_PROCESS: u32 = 0x8000_0000;
const REFUSE: u32 = 0x0005_0000 | libc::EPERM as u32;
const NOT_THERE: u32 = 0x0005_0000 | libc::ENOSYS as u32;

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const IF_EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const IF_GE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

/// The first of the x32 numbers of x86-64. No call of another architecture is
/// as high.
const X32: u32 = 0x4000_0000;

/// The numbers of the filtered calls in one set of system calls.
struct Abi {
    /// What `seccomp_data` says of a call by these numbers.
    arch: u32,
    prlimit64: u32,
    /// `sched_setscheduler`, `sched_setparam`, `sched_setattr` and
    /// `sched_setaffinity`: the first argument is the process.
    sched: [u32; 4],
    setpriority: u32,
    ioprio_set: u32,
}

/// The architecture's own numbers, and those of its 32-bit programs (i386 and
/// 32-bit ARM, for which `libc` has no names here: they are from the kernel's
/// `syscall_32.tbl` and `syscall.tbl`).
const ABIS: [Abi; 2] = [
    Abi {
        #[cfg(target_arch = "x86_64")]
        arch: 0xc000_003e,
        #[cfg(target_arch = "aarch64")]
        arch: 0xc000_00b7,
        prlimit64: libc::SYS_prlimit64 as u32,
        sched: [
            libc::SYS_sched_setscheduler as u32,
            libc::SYS_sched_setparam as u32,
            libc::SYS_sched_setattr as u32,
            libc::SYS_sched_setaffinity as u32,
        ],
        setpriority: libc::SYS_setpriority as u32,
        ioprio_set: libc::SYS_ioprio_set as u32,
    },
    #[cfg(target_arch = "x86_64")]
    Abi {
        arch: 0x4000_0003,
        prlimit64: 340,
        sched: [156, 154, 351, 241],
        setpriority: 97,
        ioprio_set: 289,
    },
    #[cfg(target_arch = "aarch64")]
    Abi {
        arch: 0x4000_0028,
        prlimit64: 369,
        sched: [156, 154, 380, 241],
        setpriority: 97,
        ioprio_set: 314,
    },
];

/// `PRIO_PROCESS` and `PRIO_PGRP`, and the same for `ioprio_set`
/// (`IOPRIO_WHO_PROCESS` and `IOPRIO_WHO_PGRP`, which `libc` does not have).
const PRIO_WHICH: [u32; 2] = [0, 1];
const IOPRIO_WHICH: [u32; 2] = [1, 2];

fn op(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// The rules for the calls of `abi`. Each block starts with the number of the
/// call loaded, and is passed over with it still loaded.
fn rules(abi: &Abi) -> Vec<sock_filter> {
    let mut out = vec![
        op(LOAD, AT_NR, 0, 0),
        // As on a kernel built without x32.
        op(IF_GE, X32, 0, 1),
        op(RETURN, NOT_THERE, 0, 0),
    ];
    // The caller's own limits, or no new limit (both halves of the pointer).
    out.extend([
        op(IF_EQ, abi.prlimit64, 0, 8),
        op(LOAD, AT_ARG0, 0, 0),
        op(IF_EQ, 0, 4, 0),
        op(LOAD, AT_ARG2, 0, 0),
        op(IF_EQ, 0, 0, 3),
        op(LOAD, AT_ARG2 + 4, 0, 0),
        op(IF_EQ, 0, 0, 1),
        op(RETURN, ALLOW, 0, 0),
        op(RETURN, REFUSE, 0, 0),
    ]);
    for call in abi.sched {
        out.extend([
            op(IF_EQ, call, 0, 4),
            op(LOAD, AT_ARG0, 0, 0),
            op(IF_EQ, 0, 0, 1),
            op(RETURN, ALLOW, 0, 0),
            op(RETURN, REFUSE, 0, 0),
        ]);
    }
    for (call, which) in [
        (abi.setpriority, PRIO_WHICH),
        (abi.ioprio_set, IOPRIO_WHICH),
    ] {
        out.extend([
            op(IF_EQ, call, 0, 7),
            op(LOAD, AT_ARG0, 0, 0),
            op(IF_EQ, which[0], 1, 0),
            op(IF_EQ, which[1], 0, 3),
            op(LOAD, AT_ARG1, 0, 0),
            op(IF_EQ, 0, 0, 1),
            op(RETURN, ALLOW, 0, 0),
            op(RETURN, REFUSE, 0, 0),
        ]);
    }
    out.push(op(RETURN, ALLOW, 0, 0));
    out
}

/// The filter of every process of a run. Made before the fork: the child may
/// not allocate.
pub(super) fn filter() -> Vec<sock_filter> {
    let mut out = vec![op(LOAD, AT_ARCH, 0, 0)];
    for abi in &ABIS {
        let rules = rules(abi);
        // A few dozen instructions, so the jump over them fits.
        out.push(op(IF_EQ, abi.arch, 0, rules.len() as u8));
        out.extend(rules);
    }
    out.push(op(RETURN, KILL_PROCESS, 0, 0));
    out
}

/// Puts the calling process, and what it starts, under `filter`. The caller
/// must have set `PR_SET_NO_NEW_PRIVS`. True when it took effect.
///
/// # Safety
/// For the forked child, between `fork` and `execve`: it is one system call,
/// so it is async-signal-safe (no allocation, no lock).
pub(super) unsafe fn apply_in_child(filter: &[sock_filter]) -> bool {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    libc::prctl(
        libc::PR_SET_SECCOMP,
        libc::SECCOMP_MODE_FILTER as libc::c_ulong,
        &program as *const libc::sock_fprog,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    ) == 0
}

#[cfg(test)]
mod tests;
