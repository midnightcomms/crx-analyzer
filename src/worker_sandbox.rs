/// Full archives and short source-viewer operations have different amounts of
/// work, but use the same containment filter and memory ceiling.
#[derive(Clone, Copy)]
pub struct WorkerLimits {
    pub cpu_seconds: u64,
    pub hard_cpu_seconds: u64,
    pub wall_seconds: u64,
}

pub const FULL_ANALYSIS_LIMITS: WorkerLimits = WorkerLimits {
    cpu_seconds: 90,
    hard_cpu_seconds: 91,
    wall_seconds: 120,
};
pub const SOURCE_OPERATION_LIMITS: WorkerLimits = WorkerLimits {
    cpu_seconds: 19,
    hard_cpu_seconds: 20,
    wall_seconds: 30,
};

pub fn lock_down() -> Result<(), String> {
    lock_down_with(SOURCE_OPERATION_LIMITS)
}

pub fn lock_down_for_analysis() -> Result<(), String> {
    lock_down_with(FULL_ANALYSIS_LIMITS)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn lock_down_with(limits: WorkerLimits) -> Result<(), String> {
    use libc::{sock_filter, sock_fprog};
    use std::io;

    // The worker receives only stdin/stdout/stderr. Close any other inherited
    // descriptor before installing the filter, including possible sockets.
    unsafe {
        if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) != 0 {
            return Err(format!(
                "Cannot close inherited handles: {}",
                io::Error::last_os_error()
            ));
        }
    }

    unsafe fn limit(
        resource: libc::__rlimit_resource_t,
        soft: u64,
        hard: u64,
    ) -> Result<(), String> {
        let bounds = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        if libc::setrlimit(resource, &bounds) != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(())
    }
    unsafe {
        limit(libc::RLIMIT_AS, 768 * 1024 * 1024, 768 * 1024 * 1024)?;
        limit(
            libc::RLIMIT_CPU,
            limits.cpu_seconds,
            limits.hard_cpu_seconds,
        )?;
        limit(libc::RLIMIT_CORE, 0, 0)?;
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!(
                "Cannot set no_new_privs: {}",
                io::Error::last_os_error()
            ));
        }
    }

    // seccomp_data: syscall number at offset 0, architecture at offset 4.
    // The worker is started with stdin/stdout pipes and no archive path.
    let mut filter = vec![
        sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        },
        sock_filter {
            code: 0x15,
            jt: 1,
            jf: 0,
            k: 0xc000003e,
        },
        sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x80000000,
        },
        sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    // Anything outside this small set returns EPERM. The set covers memory,
    // pipe I/O, time, and runtime synchronization; it grants no path lookup,
    // network socket, process creation, or file mutation syscalls.
    let allowed = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_brk,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_gettimeofday,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    for syscall in allowed {
        filter.push(sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: syscall as u32,
        });
        filter.push(sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff0000,
        });
    }
    filter.push(sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x00050000 | libc::EPERM as u32,
    });
    let program = sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    unsafe {
        if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
            return Err(format!(
                "Cannot install worker seccomp filter: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn lock_down_with(_limits: WorkerLimits) -> Result<(), String> {
    Err("Static worker sandbox is not implemented on this platform".into())
}
