//! The filter interpreted, and the filter in a forked child that makes the
//! calls on a process outside the run. As in the tests of the confinement,
//! the child makes only system calls on memory made before the fork.

use super::*;

/// What the filter answers: the few instructions it uses, interpreted.
/// `args` are the first three arguments.
fn answer(arch: u32, nr: u32, args: [u64; 3]) -> u32 {
    let filter = filter();
    let mut a = 0;
    let mut pc = 0;
    loop {
        let i = &filter[pc];
        pc += 1;
        let skip = |taken: bool| usize::from(if taken { i.jt } else { i.jf });
        match i.code {
            LOAD => {
                a = match i.k {
                    AT_NR => nr,
                    AT_ARCH => arch,
                    AT_ARG0 => args[0] as u32,
                    AT_ARG1 => args[1] as u32,
                    AT_ARG2 => args[2] as u32,
                    k if k == AT_ARG2 + 4 => (args[2] >> 32) as u32,
                    other => panic!("a load of offset {other}"),
                }
            }
            IF_EQ => pc += skip(a == i.k),
            IF_GE => pc += skip(a >= i.k),
            RETURN => return i.k,
            other => panic!("an unknown instruction {other}"),
        }
    }
}

/// A process that is not the caller, and a new limit.
const OTHER: u64 = 4242;
const NEW: u64 = 0x7ffd_0000_1000;

#[test]
fn limits_are_set_by_a_process_for_itself_alone() {
    for abi in &ABIS {
        let call = |pid, new| answer(abi.arch, abi.prlimit64, [pid, 7, new]);
        assert_eq!(call(0, NEW), ALLOW);
        assert_eq!(call(OTHER, 0), ALLOW, "reading a limit");
        assert_eq!(call(OTHER, NEW), REFUSE);
        assert_eq!(call(u64::from(u32::MAX), NEW), REFUSE);
        // A pointer with only one half set is one too.
        assert_eq!(call(OTHER, 0x1000), REFUSE);
        assert_eq!(call(OTHER, 1 << 32), REFUSE);
        // The kernel takes the low half of the pid.
        assert_eq!(call((1 << 32) | OTHER, NEW), REFUSE);
    }
}

#[test]
fn scheduling_is_set_by_a_process_for_itself_or_its_group() {
    for abi in &ABIS {
        for call in abi.sched {
            assert_eq!(answer(abi.arch, call, [0, 1, NEW]), ALLOW, "call {call}");
            assert_eq!(
                answer(abi.arch, call, [OTHER, 1, NEW]),
                REFUSE,
                "call {call}"
            );
        }
        for (call, which) in [(abi.setpriority, [0, 1]), (abi.ioprio_set, [1, 2])] {
            for kind in 0..5u64 {
                let own = which.contains(&kind);
                let want = if own { ALLOW } else { REFUSE };
                assert_eq!(answer(abi.arch, call, [kind, 0, 1]), want, "{call} {kind}");
                assert_eq!(answer(abi.arch, call, [kind, OTHER, 1]), REFUSE);
            }
        }
    }
}

#[test]
fn every_other_call_is_allowed_and_no_other_numbers_get_past() {
    for abi in &ABIS {
        let judged = [abi.prlimit64, abi.setpriority, abi.ioprio_set];
        for nr in 0..1000 {
            if !judged.contains(&nr) && !abi.sched.contains(&nr) && !abi.whole.contains(&nr) {
                assert_eq!(answer(abi.arch, nr, [OTHER, OTHER, NEW]), ALLOW, "{nr}");
            }
        }
        // x32.
        let args = [OTHER, 7, NEW];
        assert_eq!(answer(abi.arch, X32 + abi.prlimit64, args), NOT_THERE);
        assert_eq!(answer(abi.arch, X32, args), NOT_THERE);
    }
    // MIPS, say.
    assert_eq!(answer(0x0000_0008, 0, [0; 3]), KILL_PROCESS);
}

#[test]
fn what_would_outlive_the_run_is_not_there() {
    for abi in &ABIS {
        for &nr in abi.whole {
            assert_eq!(answer(abi.arch, nr, [0, 0, 0]), NOT_THERE, "{nr}");
            assert_eq!(answer(abi.arch, nr, [OTHER, OTHER, NEW]), NOT_THERE, "{nr}");
        }
    }
    // The architecture's own numbers, by name.
    let own = &ABIS[0];
    for nr in [
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmctl,
        libc::SYS_shmdt,
        libc::SYS_semget,
        libc::SYS_semop,
        libc::SYS_semtimedop,
        libc::SYS_semctl,
        libc::SYS_msgget,
        libc::SYS_msgsnd,
        libc::SYS_msgrcv,
        libc::SYS_msgctl,
        libc::SYS_mq_open,
        libc::SYS_mq_unlink,
        libc::SYS_mq_timedsend,
        libc::SYS_mq_timedreceive,
        libc::SYS_mq_notify,
        libc::SYS_mq_getsetattr,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,
    ] {
        assert!(own.whole.contains(&(nr as u32)), "{nr}");
    }
}

fn errno() -> i32 {
    // SAFETY: reads this thread's errno.
    unsafe { *libc::__errno_location() }
}

/// The wait status of a forked child that runs `body`, under the filter if
/// `filtered`, and exits with what it returns.
fn child(filtered: bool, body: impl FnOnce() -> i32) -> libc::c_int {
    let filter = filter();
    // SAFETY: fork. The child makes only system calls on memory made before,
    // and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // SAFETY: the child.
        unsafe {
            if filtered
                && (libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) != 0
                    || !apply_in_child(&filter))
            {
                libc::_exit(200);
            }
            libc::_exit(body());
        }
    }
    let mut status = 0;
    // SAFETY: waits for our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    status
}

/// What `body` returned in such a child.
fn confined(filtered: bool, body: impl FnOnce() -> i32) -> i32 {
    let status = child(filtered, body);
    assert!(libc::WIFEXITED(status), "the child was killed");
    libc::WEXITSTATUS(status)
}

/// A process of this user outside the run. Killed when dropped.
struct Outsider(std::process::Child);

impl Outsider {
    fn start() -> Self {
        Self(
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        )
    }

    fn pid(&self) -> libc::c_long {
        libc::c_long::from(self.0.id())
    }
}

impl Drop for Outsider {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 0 when the call worked, else its errno.
fn call(nr: libc::c_long, args: [libc::c_long; 4]) -> i32 {
    // SAFETY: one system call whose pointers, where it has any, are to live
    // values of the caller.
    if unsafe { libc::syscall(nr, args[0], args[1], args[2], args[3]) } < 0 {
        errno()
    } else {
        0
    }
}

/// A filtered call, with arguments the kernel takes: its name, its number and the
/// arguments.
type Case = (&'static str, libc::c_long, [libc::c_long; 4]);

#[test]
fn a_run_cannot_change_a_process_outside_it_and_can_change_itself() {
    let core = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let param = libc::sched_param { sched_priority: 0 };
    // SAFETY: plain data, for which zeroes are a value.
    let mut cpus: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: asks for this thread's own CPUs, into a set of the size given.
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut cpus) };
    assert_eq!(rc, 0);
    // `struct sched_attr` in its first version: its size, the policy (batch),
    // and zeroes.
    let mut attr = [0u32; 12];
    attr[0] = 48;
    attr[1] = libc::SCHED_BATCH as u32;

    let at = |p: *const libc::c_void| p as libc::c_long;
    let cases = |pid: libc::c_long| -> [Case; 7] {
        [
            (
                "prlimit64",
                libc::SYS_prlimit64,
                [
                    pid,
                    libc::RLIMIT_CORE as libc::c_long,
                    at((&core as *const libc::rlimit64).cast()),
                    0,
                ],
            ),
            (
                "sched_setscheduler",
                libc::SYS_sched_setscheduler,
                [
                    pid,
                    libc::c_long::from(libc::SCHED_BATCH),
                    at((&param as *const libc::sched_param).cast()),
                    0,
                ],
            ),
            (
                "sched_setparam",
                libc::SYS_sched_setparam,
                [pid, at((&param as *const libc::sched_param).cast()), 0, 0],
            ),
            (
                "sched_setattr",
                libc::SYS_sched_setattr,
                [pid, at(attr.as_ptr().cast()), 0, 0],
            ),
            (
                "sched_setaffinity",
                libc::SYS_sched_setaffinity,
                [
                    pid,
                    std::mem::size_of::<libc::cpu_set_t>() as libc::c_long,
                    at((&cpus as *const libc::cpu_set_t).cast()),
                    0,
                ],
            ),
            ("setpriority", libc::SYS_setpriority, [0, pid, 19, 0]),
            // The best-effort class, its lowest level.
            ("ioprio_set", libc::SYS_ioprio_set, [1, pid, 2 << 13 | 7, 0]),
        ]
    };

    let outside = Outsider::start();
    for (name, nr, args) in cases(outside.pid()) {
        // What the filter is for: the kernel itself allows it.
        assert_eq!(confined(false, || call(nr, args)), 0, "{name}, no filter");
        assert_eq!(confined(true, || call(nr, args)), libc::EPERM, "{name}");
    }
    for (name, nr, args) in cases(0) {
        assert_eq!(confined(true, || call(nr, args)), 0, "{name} on itself");
    }
    // Every process of the user, which the wrapper is one of.
    for (nr, which) in [(libc::SYS_setpriority, 2), (libc::SYS_ioprio_set, 3)] {
        assert_eq!(
            confined(true, || call(nr, [which, 0, 2 << 13 | 7, 0])),
            libc::EPERM
        );
    }
    // Reading a limit of the outsider.
    let mut old = core;
    let into = at((&mut old as *mut libc::rlimit64).cast());
    let read = [outside.pid(), libc::RLIMIT_NOFILE as libc::c_long, 0, into];
    assert_eq!(confined(true, || call(libc::SYS_prlimit64, read)), 0);
}

#[test]
fn a_run_can_make_no_ipc_object_or_key() {
    // None of these makes anything: no key, no create flag, a key type that
    // is not there. Without the filter the kernel answers them itself.
    const NO_KEY: libc::c_long = 0x4657_0001;
    let name = c"ferrowarden-test-none";
    let kind = c"ferrowarden-no-such-type";
    let at = |p: *const libc::c_char| p as libc::c_long;
    let cases: [Case; 7] = [
        ("shmget", libc::SYS_shmget, [NO_KEY, 4096, 0, 0]),
        ("semget", libc::SYS_semget, [NO_KEY, 1, 0, 0]),
        ("msgget", libc::SYS_msgget, [NO_KEY, 0, 0, 0]),
        (
            "mq_open",
            libc::SYS_mq_open,
            [at(name.as_ptr()), libc::O_RDONLY as libc::c_long, 0, 0],
        ),
        (
            "add_key",
            libc::SYS_add_key,
            [at(kind.as_ptr()), at(name.as_ptr()), 0, 0],
        ),
        (
            "request_key",
            libc::SYS_request_key,
            [at(kind.as_ptr()), at(name.as_ptr()), 0, 0],
        ),
        // KEYCTL_GET_KEYRING_ID of the session keyring, not made if missing.
        ("keyctl", libc::SYS_keyctl, [0, -3, 0, 0]),
    ];
    for (name, nr, args) in cases {
        assert_eq!(confined(true, || call(nr, args)), libc::ENOSYS, "{name}");
        // By number it is the call it is meant to be: without the filter the
        // kernel answers it. A kernel built without System V IPC, message
        // queues or keys answers ENOSYS itself, and then there is nothing to
        // compare with.
        if confined(false, || call(nr, args)) == libc::ENOSYS {
            eprintln!("{name}: this kernel has no such call; not compared with the filter");
        }
    }
}

#[test]
fn what_a_run_starts_has_the_filter_too() {
    let outside = Outsider::start();
    let pid = outside.pid();
    let grandchild = || {
        // SAFETY: fork; the grandchild makes one system call and exits.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let got = call(libc::SYS_setpriority, [0, pid, 19, 0]);
            // SAFETY: ends the grandchild.
            unsafe { libc::_exit(got) };
        }
        let mut status = 0;
        // SAFETY: waits for our own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        libc::WEXITSTATUS(status)
    };
    assert_eq!(confined(true, grandchild), libc::EPERM);
}

/// A system call by the numbers of i386, as a 32-bit program makes it, and so
/// can a 64-bit one. What the kernel answers (the negated errno on a failure).
#[cfg(target_arch = "x86_64")]
fn call_32(nr: u32, args: [u32; 3]) -> i32 {
    let mut result = nr as i32;
    // SAFETY: one system call. The callers give it no pointer to memory that
    // is in use; `rbx`, which the compiler keeps, is put back.
    unsafe {
        std::arch::asm!(
            "xchg {first:r}, rbx",
            "int 0x80",
            "xchg {first:r}, rbx",
            first = inout(reg) u64::from(args[0]) => _,
            inout("eax") result,
            in("ecx") args[1],
            in("edx") args[2],
            in("esi") 0,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
        );
    }
    result
}

#[cfg(target_arch = "x86_64")]
#[test]
fn the_calls_of_a_32_bit_program_are_no_way_round() {
    // A kernel without the 32-bit calls ends a process that makes one, and
    // then there is no way round to close. Number 20 is `getpid`.
    // A filter the test inherited may answer them with an error instead,
    // which is no way round to close either.
    let probe = child(false, || i32::from(call_32(20, [0; 3]) <= 0));
    if !libc::WIFEXITED(probe) || libc::WEXITSTATUS(probe) != 0 {
        return;
    }
    let outside = Outsider::start();
    let pid = outside.pid() as u32;
    let abi = &ABIS[1];
    // The pointer is to nothing: the filter answers before the kernel reads it.
    for (nr, args) in [
        (abi.prlimit64, [pid, 4, 8]),
        (abi.sched[0], [pid, 3, 8]),
        (abi.sched[1], [pid, 8, 0]),
        (abi.sched[2], [pid, 8, 0]),
        (abi.sched[3], [pid, 8, 8]),
        (abi.setpriority, [0, pid, 19]),
        (abi.ioprio_set, [1, pid, 2 << 13 | 7]),
    ] {
        let own = [
            if args[0] == pid { 0 } else { args[0] },
            if args[1] == pid { 0 } else { args[1] },
            args[2],
        ];
        assert_eq!(confined(true, || -call_32(nr, args)), libc::EPERM, "{nr}");
        // By number it is the call it is meant to be: without a filter the
        // kernel looks at the outsider, or at the pointer, and not at nothing.
        assert_ne!(confined(false, || -call_32(nr, args)), libc::EPERM, "{nr}");
        assert_ne!(confined(false, || -call_32(nr, args)), libc::ENOSYS, "{nr}");
        // On itself it is the kernel's to answer.
        assert_ne!(confined(true, || -call_32(nr, own)), libc::EPERM, "{nr}");
    }
    // System V IPC through `ipc` (117): `SHMGET` (23) of a key that is not
    // there, with no create flag, and the call of its own (395).
    for (nr, args) in [
        (117, [23, 0x4657_0001, 4096]),
        (395, [0x4657_0001, 4096, 0]),
    ] {
        assert_eq!(confined(true, || -call_32(nr, args)), libc::ENOSYS, "{nr}");
        // A working 32-bit `getpid` does not mean the kernel has System V
        // IPC: without it the kernel answers ENOSYS itself.
        if confined(false, || -call_32(nr, args)) == libc::ENOSYS {
            eprintln!(
                "32-bit call {nr}: this kernel has no such call; not compared with the filter"
            );
        }
    }
}
