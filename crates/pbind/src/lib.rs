// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// C-style type names follow, opt out of warnings for using names from headers.
#![allow(non_camel_case_types)]

//! Utility functions for binding LWPs to specific CPUs.
//!
//! On illumos this wraps `sysconf(3c)` and `processor_bind(2)`, plus a few
//! constants out of related headers. On Linux it uses `sched_getaffinity(2)`
//! and `sched_setaffinity(2)`.

use std::io::Error;

// From `<sys/types.h>`
pub type id_t = i32;

// From `<sys/processor.h>`
pub type processorid_t = i32;

// From `<sys/procset.h>`
pub type idtype_t = i32;

/// The enum values `idtype_t` can be. This is separate to be more explicit that
/// idtype_t is the ABI type, but is `repr(i32)` to make casting to `idtype_t`
/// trivial.
#[allow(non_camel_case_types)]
#[repr(i32)]
pub enum IdType {
    P_PID,
    P_PPID,
    P_PGID,
    P_SID,
    P_CID,
    P_UID,
    P_GID,
    P_ALL,
    P_LWPID,
    P_TASKID,
    P_PROJID,
    P_POOLID,
    P_ZONEID,
    P_CTID,
    P_CPUID,
    P_PSETID,
}

/// Returns an `i32` to match `processorid_t`, so that `0..online_cpus()`
/// produces a range of processor IDs without additional translation needed.
///
/// This is really just a wrapper for `sysconf(_SC_NPROCESSORS_ONLN)`.
pub fn online_cpus() -> Result<i32, Error> {
    let res = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };

    if res == -1 {
        return Err(Error::last_os_error());
    }

    res.try_into().map_err(|_| {
        // sysconf() reports more than 2^31 processors?!
        Error::other(format!("too many processors: {res}"))
    })
}

#[cfg(target_os = "illumos")]
/// Bind this LWP to the specified processor.
///
/// Returns the previous processor binding for this LWP, if any was set,
/// otherwise `None`
pub fn bind_lwp(
    bind_cpu: Option<processorid_t>,
) -> Result<Option<processorid_t>, Error> {
    extern "C" {
        fn processor_bind(
            idtype: idtype_t,
            id: id_t,
            processorid: processorid_t,
            obind: *mut processorid_t,
        ) -> i32;
    }

    // From `<sys/types.h>`.
    const P_MYID: id_t = -1;

    // From `common/sys/processor.h`: sentinel indicating
    // > "LWP/thread is not bound"
    const PBIND_NONE: processorid_t = -1;

    let newbind: processorid_t = bind_cpu.unwrap_or(PBIND_NONE);
    let mut obind: processorid_t = PBIND_NONE;

    let res = unsafe {
        processor_bind(
            IdType::P_LWPID as i32,
            P_MYID,
            newbind,
            &mut obind as *mut processorid_t,
        )
    };

    if res != 0 {
        return Err(Error::last_os_error());
    }

    let oldproc = if obind != PBIND_NONE { Some(obind) } else { None };

    Ok(oldproc)
}

#[cfg(target_os = "linux")]
/// Bind this LWP to the specified processor.
///
/// Returns the previous processor binding for this LWP, if any was set,
/// otherwise `None`.
pub fn bind_lwp(
    bind_cpu: Option<processorid_t>,
) -> Result<Option<processorid_t>, Error> {
    use std::mem::{size_of, zeroed};
    use std::sync::OnceLock;

    // Cache the process's initial allowed CPU mask before any binding narrows
    // it so that unbinding (`bind_cpu == None`) restores a valid mask even
    // inside restricted cgroups/containers.
    static INITIAL_CPUSET: OnceLock<libc::cpu_set_t> = OnceLock::new();

    if let Some(cpu) = bind_cpu {
        if cpu < 0 || (cpu as usize) >= libc::CPU_SETSIZE as usize {
            return Err(Error::from_raw_os_error(libc::EINVAL));
        }
    }

    let mut old_set: libc::cpu_set_t = unsafe { zeroed() };
    let res = unsafe {
        libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut old_set)
    };
    if res != 0 {
        return Err(Error::last_os_error());
    }

    let initial_set = INITIAL_CPUSET.get_or_init(|| old_set);

    let oldproc = if unsafe { libc::CPU_COUNT(&old_set) } == 1 {
        (0..libc::CPU_SETSIZE as usize)
            .find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &old_set) })
            .map(|cpu| cpu as processorid_t)
    } else {
        None
    };

    let new_set = match bind_cpu {
        Some(cpu) => {
            let mut set: libc::cpu_set_t = unsafe { zeroed() };
            unsafe {
                libc::CPU_ZERO(&mut set);
                libc::CPU_SET(cpu as usize, &mut set);
            }
            set
        }
        None => *initial_set,
    };

    let res = unsafe {
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &new_set)
    };
    if res != 0 {
        return Err(Error::last_os_error());
    }

    Ok(oldproc)
}

#[cfg(not(any(target_os = "illumos", target_os = "linux")))]
/// On non-illumos, non-Linux targets, we're not actually running a VM. We do
/// need the crate to compile to be nicer for blanket `cargo test` invocations
/// on other platforms. So a no-op function will do.
pub fn bind_lwp(
    _bind_cpu: Option<processorid_t>,
) -> Result<Option<processorid_t>, Error> {
    Ok(None)
}

/// Run the provided function without any processor binding active on the
/// current LWP. The LWP's original processor binding is restored after the
/// function returns.
///
/// If the function panics, the LWP's original processor binding will not be
/// restored.
pub fn with_unbound_lwp<T: Sized>(f: impl FnOnce() -> T) -> T {
    let oldbind = bind_lwp(None).expect("can unbind this LWP");

    let res = f();

    bind_lwp(oldbind).expect("can re-bind this LWP as it was");

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_online_cpus() {
        let count = online_cpus().expect("can query online CPU count");
        assert!(count >= 1, "expected at least 1 online CPU, got {count}");
    }

    #[cfg(target_os = "linux")]
    fn current_allowed_cpus() -> Vec<processorid_t> {
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        let res = unsafe {
            libc::sched_getaffinity(
                0,
                std::mem::size_of::<libc::cpu_set_t>(),
                &mut set,
            )
        };
        assert_eq!(res, 0, "sched_getaffinity failed");

        (0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
            .map(|cpu| cpu as processorid_t)
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bind_and_unbind_lwp() {
        std::thread::spawn(|| {
            let allowed = current_allowed_cpus();
            assert!(!allowed.is_empty());

            let cpu0 = allowed[0];
            let prev = bind_lwp(Some(cpu0)).expect("can bind to allowed CPU");
            if allowed.len() > 1 {
                assert_eq!(prev, None);
            } else {
                assert_eq!(prev, Some(cpu0));
            }
            assert_eq!(current_allowed_cpus(), vec![cpu0]);

            let last_bound = if allowed.len() >= 2 {
                let cpu1 = allowed[1];
                let prev = bind_lwp(Some(cpu1))
                    .expect("can rebind to second allowed CPU");
                assert_eq!(prev, Some(cpu0));
                assert_eq!(current_allowed_cpus(), vec![cpu1]);
                cpu1
            } else {
                let prev = bind_lwp(Some(cpu0))
                    .expect("can rebind to same allowed CPU");
                assert_eq!(prev, Some(cpu0));
                cpu0
            };

            let prev = bind_lwp(None).expect("can unbind LWP");
            assert_eq!(prev, Some(last_bound));
            assert_eq!(current_allowed_cpus(), allowed);

            let prev = bind_lwp(None).expect("can unbind already-unbound LWP");
            if allowed.len() > 1 {
                assert_eq!(prev, None);
            } else {
                assert_eq!(prev, Some(cpu0));
            }
            assert_eq!(current_allowed_cpus(), allowed);
        })
        .join()
        .expect("worker thread panicked");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_with_unbound_lwp() {
        std::thread::spawn(|| {
            let allowed = current_allowed_cpus();
            assert!(!allowed.is_empty());

            let cpu0 = allowed[0];
            bind_lwp(Some(cpu0)).expect("can bind to allowed CPU");
            assert_eq!(current_allowed_cpus(), vec![cpu0]);

            let val = with_unbound_lwp(|| {
                assert_eq!(current_allowed_cpus(), allowed);
                42
            });
            assert_eq!(val, 42);
            assert_eq!(current_allowed_cpus(), vec![cpu0]);

            let prev = bind_lwp(None).expect("can restore unbound affinity");
            assert_eq!(prev, Some(cpu0));
            assert_eq!(current_allowed_cpus(), allowed);

            let val = with_unbound_lwp(|| {
                assert_eq!(current_allowed_cpus(), allowed);
                "still-unbound"
            });
            assert_eq!(val, "still-unbound");
            assert_eq!(current_allowed_cpus(), allowed);
        })
        .join()
        .expect("worker thread panicked");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_bind_lwp_invalid_cpu() {
        std::thread::spawn(|| {
            let allowed = current_allowed_cpus();

            for invalid in [-1, libc::CPU_SETSIZE, libc::CPU_SETSIZE + 100] {
                let err = bind_lwp(Some(invalid))
                    .expect_err("binding to invalid CPU must fail");
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
            }

            assert_eq!(current_allowed_cpus(), allowed);
        })
        .join()
        .expect("worker thread panicked");
    }
}
