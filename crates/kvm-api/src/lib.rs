// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Safe and minimal-unsafe wrappers around Linux x86_64 KVM ioctls.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Result};
use std::mem::{align_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};

pub mod sys;
pub use sys::*;

pub const KVM_DEV_PATH: &str = "/dev/kvm";

#[cfg(target_os = "linux")]
unsafe fn ioctl_raw(fd: RawFd, req: u64, arg: usize) -> Result<i32> {
    let res = libc::ioctl(fd, req as libc::Ioctl, arg);
    if res < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(res)
    }
}

#[cfg(not(target_os = "linux"))]
unsafe fn ioctl_raw(_fd: RawFd, _req: u64, _arg: usize) -> Result<i32> {
    Err(Error::new(ErrorKind::Unsupported, "KVM is only supported on Linux"))
}

/// Handle to `/dev/kvm`.
pub struct KvmFd(File);

impl KvmFd {
    pub fn open() -> Result<Self> {
        let f = OpenOptions::new().read(true).write(true).open(KVM_DEV_PATH)?;
        Ok(Self(f))
    }

    pub fn api_version(&self) -> Result<u32> {
        let v = unsafe { ioctl_raw(self.as_raw_fd(), KVM_GET_API_VERSION, 0) }?;
        Ok(v as u32)
    }

    pub fn check_extension(&self, cap: u32) -> Result<i32> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_CHECK_EXTENSION, cap as usize)
        }
    }

    pub fn get_vcpu_mmap_size(&self) -> Result<usize> {
        let sz =
            unsafe { ioctl_raw(self.as_raw_fd(), KVM_GET_VCPU_MMAP_SIZE, 0) }?;
        Ok(sz as usize)
    }

    pub fn create_vm(&self) -> Result<VmFd> {
        let fd = unsafe { ioctl_raw(self.as_raw_fd(), KVM_CREATE_VM, 0) }?;
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(VmFd(file))
    }

    pub fn get_supported_cpuid(&self) -> Result<Vec<kvm_cpuid_entry2>> {
        self.get_cpuid_list(KVM_GET_SUPPORTED_CPUID)
    }

    pub fn get_emulated_cpuid(&self) -> Result<Vec<kvm_cpuid_entry2>> {
        self.get_cpuid_list(KVM_GET_EMULATED_CPUID)
    }

    fn get_cpuid_list(&self, ioctl_req: u64) -> Result<Vec<kvm_cpuid_entry2>> {
        let mut cap: usize = 64;
        loop {
            let mut buf =
                FlexibleBuffer::<kvm_cpuid2, kvm_cpuid_entry2>::new(cap);
            buf.header_mut().nent = cap as u32;
            match unsafe {
                ioctl_raw(
                    self.as_raw_fd(),
                    ioctl_req,
                    buf.as_mut_ptr() as usize,
                )
            } {
                Ok(_) => {
                    let count = buf.header().nent as usize;
                    return Ok(buf.entries()[..count].to_vec());
                }
                Err(e) if e.raw_os_error() == Some(libc::E2BIG) => {
                    cap *= 2;
                    if cap > 4096 {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn get_msr_index_list(&self) -> Result<Vec<u32>> {
        let mut probe = kvm_msr_list { nmsrs: 0 };
        let count = match unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_MSR_INDEX_LIST,
                (&mut probe as *mut kvm_msr_list) as usize,
            )
        } {
            Ok(_) => probe.nmsrs as usize,
            Err(e) if e.raw_os_error() == Some(libc::E2BIG) => {
                probe.nmsrs as usize
            }
            Err(e) => return Err(e),
        };
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut buf = FlexibleBuffer::<kvm_msr_list, u32>::new(count);
        buf.header_mut().nmsrs = count as u32;
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_MSR_INDEX_LIST,
                buf.as_mut_ptr() as usize,
            )?;
        }
        let got = (buf.header().nmsrs as usize).min(count);
        Ok(buf.entries()[..got].to_vec())
    }
}

impl AsRawFd for KvmFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Query and cache the KVM API version from `/dev/kvm`.
pub fn api_version() -> Result<u32> {
    static CACHED: AtomicI64 = AtomicI64::new(-1);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached >= 0 {
        return Ok(cached as u32);
    }
    let kvm = KvmFd::open()?;
    let ver = kvm.api_version()?;
    CACHED.store(i64::from(ver), Ordering::Relaxed);
    Ok(ver)
}

/// Handle to a KVM VM file descriptor.
pub struct VmFd(File);

impl VmFd {
    pub fn check_extension(&self, cap: u32) -> Result<i32> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_CHECK_EXTENSION, cap as usize)
        }
    }

    pub fn enable_cap(&self, cap: &kvm_enable_cap) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_ENABLE_CAP,
                (cap as *const kvm_enable_cap) as usize,
            )?;
        }
        Ok(())
    }

    pub fn set_tss_addr(&self, addr: u64) -> Result<()> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_SET_TSS_ADDR, addr as usize)?;
        }
        Ok(())
    }

    pub fn set_identity_map_addr(&self, mut addr: u64) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_IDENTITY_MAP_ADDR,
                (&mut addr as *mut u64) as usize,
            )?;
        }
        Ok(())
    }

    pub fn create_irqchip(&self) -> Result<()> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_CREATE_IRQCHIP, 0)?;
        }
        Ok(())
    }

    pub fn create_pit2(&self, config: &kvm_pit_config) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_CREATE_PIT2,
                (config as *const kvm_pit_config) as usize,
            )?;
        }
        Ok(())
    }

    pub fn set_user_memory_region(
        &self,
        region: &kvm_userspace_memory_region,
    ) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_USER_MEMORY_REGION,
                (region as *const kvm_userspace_memory_region) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_dirty_log(&self, slot: u32, bitmap: &mut [u8]) -> Result<()> {
        let mut log = kvm_dirty_log {
            slot,
            padding1: 0,
            bitmap: kvm_dirty_log_bitmap {
                dirty_bitmap: bitmap.as_mut_ptr() as *mut libc::c_void,
            },
        };
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_DIRTY_LOG,
                (&mut log as *mut kvm_dirty_log) as usize,
            )?;
        }
        Ok(())
    }

    pub fn clear_dirty_log(
        &self,
        slot: u32,
        first_page: u64,
        num_pages: u32,
        bitmap: &mut [u8],
    ) -> Result<()> {
        let mut log = kvm_clear_dirty_log {
            slot,
            num_pages,
            first_page,
            bitmap: kvm_dirty_log_bitmap {
                dirty_bitmap: bitmap.as_mut_ptr() as *mut libc::c_void,
            },
        };
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_CLEAR_DIRTY_LOG,
                (&mut log as *mut kvm_clear_dirty_log) as usize,
            )?;
        }
        Ok(())
    }

    pub fn irq_line(&self, irq: u32, level: bool) -> Result<()> {
        let mut req = kvm_irq_level { irq, level: u32::from(level) };
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_IRQ_LINE,
                (&mut req as *mut kvm_irq_level) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_irqchip(&self, chip_id: u32) -> Result<kvm_irqchip> {
        let mut chip = kvm_irqchip { chip_id, ..Default::default() };
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_IRQCHIP,
                (&mut chip as *mut kvm_irqchip) as usize,
            )?;
        }
        Ok(chip)
    }

    pub fn set_irqchip(&self, chip: &kvm_irqchip) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_IRQCHIP,
                (chip as *const kvm_irqchip) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_pit2(&self) -> Result<kvm_pit_state2> {
        let mut pit = kvm_pit_state2::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_PIT2,
                (&mut pit as *mut kvm_pit_state2) as usize,
            )?;
        }
        Ok(pit)
    }

    pub fn set_pit2(&self, pit: &kvm_pit_state2) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_PIT2,
                (pit as *const kvm_pit_state2) as usize,
            )?;
        }
        Ok(())
    }

    pub fn signal_msi(&self, msi: &kvm_msi) -> Result<i32> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SIGNAL_MSI,
                (msi as *const kvm_msi) as usize,
            )
        }
    }

    pub fn get_clock(&self) -> Result<kvm_clock_data> {
        let mut data = kvm_clock_data::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_CLOCK,
                (&mut data as *mut kvm_clock_data) as usize,
            )?;
        }
        Ok(data)
    }

    pub fn set_clock(&self, data: &kvm_clock_data) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_CLOCK,
                (data as *const kvm_clock_data) as usize,
            )?;
        }
        Ok(())
    }

    pub fn set_msr_filter(&self, filter: &kvm_msr_filter) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_X86_SET_MSR_FILTER,
                (filter as *const kvm_msr_filter) as usize,
            )?;
        }
        Ok(())
    }

    pub fn create_vcpu(&self, id: u32, mmap_size: usize) -> Result<VcpuFd> {
        if mmap_size < size_of::<kvm_run>() {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "vcpu mmap size smaller than kvm_run",
            ));
        }
        let fd = unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_CREATE_VCPU, id as usize)
        }?;
        let file = unsafe { File::from_raw_fd(fd) };

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mmap_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        let run_ptr = NonNull::new(ptr as *mut kvm_run)
            .expect("mmap returned non-null pointer");

        Ok(VcpuFd { file, run_ptr, mmap_size })
    }
}

impl AsRawFd for VmFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Handle to a KVM vCPU file descriptor and its `mmap`-ed `kvm_run` page.
pub struct VcpuFd {
    file: File,
    run_ptr: NonNull<kvm_run>,
    mmap_size: usize,
}

// Safety: `VcpuFd` owns an OS file descriptor and its shared kernel mmap.
// Access to `kvm_run` fields is synchronized by callers (only the vCPU's run
// thread reads/writes exit fields, while `set_immediate_exit` uses an atomic
// store to the `immediate_exit` byte).
unsafe impl Send for VcpuFd {}
unsafe impl Sync for VcpuFd {}

impl Drop for VcpuFd {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(
                self.run_ptr.as_ptr() as *mut libc::c_void,
                self.mmap_size,
            );
        }
    }
}

impl AsRawFd for VcpuFd {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl VcpuFd {
    /// Execute the vCPU until the next VM exit (or `EINTR` / error).
    pub fn run(&self) -> Result<()> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_RUN, 0)?;
        }
        Ok(())
    }

    /// Raw pointer to the `mmap`-ed `kvm_run` structure.
    pub fn kvm_run_ptr(&self) -> *mut kvm_run {
        self.run_ptr.as_ptr()
    }

    /// Length of the `kvm_run` mmap region in bytes.
    pub fn mmap_len(&self) -> usize {
        self.mmap_size
    }

    /// Atomically set `kvm_run.immediate_exit` (safe to call from any thread).
    pub fn set_immediate_exit(&self, val: u8) {
        let ptr = unsafe {
            std::ptr::addr_of!((*self.run_ptr.as_ptr()).immediate_exit)
        } as *const AtomicU8;
        unsafe { (*ptr).store(val, Ordering::SeqCst) };
    }

    pub fn get_regs(&self) -> Result<kvm_regs> {
        let mut regs = kvm_regs::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_REGS,
                (&mut regs as *mut kvm_regs) as usize,
            )?;
        }
        Ok(regs)
    }

    pub fn set_regs(&self, regs: &kvm_regs) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_REGS,
                (regs as *const kvm_regs) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_sregs(&self) -> Result<kvm_sregs> {
        let mut sregs = kvm_sregs::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_SREGS,
                (&mut sregs as *mut kvm_sregs) as usize,
            )?;
        }
        Ok(sregs)
    }

    pub fn set_sregs(&self, sregs: &kvm_sregs) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_SREGS,
                (sregs as *const kvm_sregs) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_fpu(&self) -> Result<kvm_fpu> {
        let mut fpu = kvm_fpu::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_FPU,
                (&mut fpu as *mut kvm_fpu) as usize,
            )?;
        }
        Ok(fpu)
    }

    pub fn set_fpu(&self, fpu: &kvm_fpu) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_FPU,
                (fpu as *const kvm_fpu) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_xsave(&self) -> Result<kvm_xsave> {
        let mut xsave = kvm_xsave::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_XSAVE,
                (&mut xsave as *mut kvm_xsave) as usize,
            )?;
        }
        Ok(xsave)
    }

    pub fn set_xsave(&self, xsave: &kvm_xsave) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_XSAVE,
                (xsave as *const kvm_xsave) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_xcrs(&self) -> Result<kvm_xcrs> {
        let mut xcrs = kvm_xcrs::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_XCRS,
                (&mut xcrs as *mut kvm_xcrs) as usize,
            )?;
        }
        Ok(xcrs)
    }

    pub fn set_xcrs(&self, xcrs: &kvm_xcrs) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_XCRS,
                (xcrs as *const kvm_xcrs) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_debugregs(&self) -> Result<kvm_debugregs> {
        let mut regs = kvm_debugregs::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_DEBUGREGS,
                (&mut regs as *mut kvm_debugregs) as usize,
            )?;
        }
        Ok(regs)
    }

    pub fn set_debugregs(&self, regs: &kvm_debugregs) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_DEBUGREGS,
                (regs as *const kvm_debugregs) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_msrs(&self, entries: &mut [kvm_msr_entry]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut buf =
            FlexibleBuffer::<kvm_msrs, kvm_msr_entry>::new(entries.len());
        buf.header_mut().nmsrs = entries.len() as u32;
        buf.entries_mut().copy_from_slice(entries);
        let n = unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_MSRS,
                buf.as_mut_ptr() as usize,
            )?
        } as usize;
        let copied = n.min(entries.len());
        entries[..copied].copy_from_slice(&buf.entries()[..copied]);
        Ok(copied)
    }

    pub fn set_msrs(&self, entries: &[kvm_msr_entry]) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut buf =
            FlexibleBuffer::<kvm_msrs, kvm_msr_entry>::new(entries.len());
        buf.header_mut().nmsrs = entries.len() as u32;
        buf.entries_mut().copy_from_slice(entries);
        let n = unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_MSRS,
                buf.as_mut_ptr() as usize,
            )?
        } as usize;
        Ok(n)
    }

    pub fn set_cpuid2(&self, entries: &[kvm_cpuid_entry2]) -> Result<()> {
        let mut buf =
            FlexibleBuffer::<kvm_cpuid2, kvm_cpuid_entry2>::new(entries.len());
        buf.header_mut().nent = entries.len() as u32;
        buf.entries_mut().copy_from_slice(entries);
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_CPUID2,
                buf.as_mut_ptr() as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_cpuid2(&self) -> Result<Vec<kvm_cpuid_entry2>> {
        let mut cap: usize = 64;
        loop {
            let mut buf =
                FlexibleBuffer::<kvm_cpuid2, kvm_cpuid_entry2>::new(cap);
            buf.header_mut().nent = cap as u32;
            match unsafe {
                ioctl_raw(
                    self.as_raw_fd(),
                    KVM_GET_CPUID2,
                    buf.as_mut_ptr() as usize,
                )
            } {
                Ok(_) => {
                    let count = buf.header().nent as usize;
                    return Ok(buf.entries()[..count].to_vec());
                }
                Err(e) if e.raw_os_error() == Some(libc::E2BIG) => {
                    cap *= 2;
                    if cap > 4096 {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn get_lapic(&self) -> Result<kvm_lapic_state> {
        let mut lapic = kvm_lapic_state::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_LAPIC,
                (&mut lapic as *mut kvm_lapic_state) as usize,
            )?;
        }
        Ok(lapic)
    }

    pub fn set_lapic(&self, lapic: &kvm_lapic_state) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_LAPIC,
                (lapic as *const kvm_lapic_state) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_mp_state(&self) -> Result<kvm_mp_state> {
        let mut state = kvm_mp_state::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_MP_STATE,
                (&mut state as *mut kvm_mp_state) as usize,
            )?;
        }
        Ok(state)
    }

    pub fn set_mp_state(&self, state: &kvm_mp_state) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_MP_STATE,
                (state as *const kvm_mp_state) as usize,
            )?;
        }
        Ok(())
    }

    pub fn get_vcpu_events(&self) -> Result<kvm_vcpu_events> {
        let mut events = kvm_vcpu_events::default();
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_GET_VCPU_EVENTS,
                (&mut events as *mut kvm_vcpu_events) as usize,
            )?;
        }
        Ok(events)
    }

    pub fn set_vcpu_events(&self, events: &kvm_vcpu_events) -> Result<()> {
        unsafe {
            ioctl_raw(
                self.as_raw_fd(),
                KVM_SET_VCPU_EVENTS,
                (events as *const kvm_vcpu_events) as usize,
            )?;
        }
        Ok(())
    }

    pub fn nmi(&self) -> Result<()> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_NMI, 0)?;
        }
        Ok(())
    }

    pub fn get_tsc_khz(&self) -> Result<u32> {
        let khz = unsafe { ioctl_raw(self.as_raw_fd(), KVM_GET_TSC_KHZ, 0) }?;
        Ok(khz as u32)
    }

    pub fn set_tsc_khz(&self, khz: u32) -> Result<()> {
        unsafe {
            ioctl_raw(self.as_raw_fd(), KVM_SET_TSC_KHZ, khz as usize)?;
        }
        Ok(())
    }
}

/// Heap-allocated buffer for C flexible-array-member structs (`Header` followed
/// immediately by `count` elements of `Entry`).
struct FlexibleBuffer<H, E> {
    ptr: NonNull<u8>,
    layout: Layout,
    entries_offset: usize,
    count: usize,
    _marker: std::marker::PhantomData<(H, E)>,
}

impl<H, E> FlexibleBuffer<H, E> {
    fn new(count: usize) -> Self {
        let align = align_of::<H>().max(align_of::<E>());
        let header_sz = size_of::<H>();
        let entries_offset =
            (header_sz + align_of::<E>() - 1) & !(align_of::<E>() - 1);
        let total = entries_offset
            .checked_add(
                count.checked_mul(size_of::<E>()).expect("size overflow"),
            )
            .expect("size overflow")
            .max(1);
        let layout = Layout::from_size_align(total, align)
            .expect("valid FlexibleBuffer layout");
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).expect("allocation failed");
        Self {
            ptr,
            layout,
            entries_offset,
            count,
            _marker: std::marker::PhantomData,
        }
    }

    fn as_mut_ptr(&mut self) -> *mut H {
        self.ptr.as_ptr() as *mut H
    }

    fn header(&self) -> &H {
        unsafe { &*(self.ptr.as_ptr() as *const H) }
    }

    fn header_mut(&mut self) -> &mut H {
        unsafe { &mut *(self.ptr.as_ptr() as *mut H) }
    }

    fn entries(&self) -> &[E] {
        if self.count == 0 {
            return &[];
        }
        unsafe {
            std::slice::from_raw_parts(
                self.ptr.as_ptr().add(self.entries_offset) as *const E,
                self.count,
            )
        }
    }

    fn entries_mut(&mut self) -> &mut [E] {
        if self.count == 0 {
            return &mut [];
        }
        unsafe {
            std::slice::from_raw_parts_mut(
                self.ptr.as_ptr().add(self.entries_offset) as *mut E,
                self.count,
            )
        }
    }
}

impl<H, E> Drop for FlexibleBuffer<H, E> {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn abi_struct_sizes_and_offsets() {
        assert_eq!(size_of::<kvm_run>(), 2352);
        assert_eq!(size_of::<kvm_regs>(), 144);
        assert_eq!(size_of::<kvm_sregs>(), 312);
        assert_eq!(size_of::<kvm_sregs2>(), 320);
        assert_eq!(size_of::<kvm_segment>(), 24);
        assert_eq!(size_of::<kvm_dtable>(), 16);
        assert_eq!(size_of::<kvm_fpu>(), 416);
        assert_eq!(size_of::<kvm_xsave>(), 4096);
        assert_eq!(size_of::<kvm_xcrs>(), 392);
        assert_eq!(size_of::<kvm_debugregs>(), 128);
        assert_eq!(size_of::<kvm_msrs>(), 8);
        assert_eq!(size_of::<kvm_msr_entry>(), 16);
        assert_eq!(size_of::<kvm_cpuid2>(), 8);
        assert_eq!(size_of::<kvm_cpuid_entry2>(), 40);
        assert_eq!(size_of::<kvm_lapic_state>(), 1024);
        assert_eq!(size_of::<kvm_mp_state>(), 4);
        assert_eq!(size_of::<kvm_vcpu_events>(), 64);
        assert_eq!(size_of::<kvm_irqchip>(), 520);
        assert_eq!(size_of::<kvm_pic_state>(), 16);
        assert_eq!(size_of::<kvm_ioapic_state>(), 216);
        assert_eq!(size_of::<kvm_pit_config>(), 64);
        assert_eq!(size_of::<kvm_pit_channel_state>(), 24);
        assert_eq!(size_of::<kvm_pit_state2>(), 112);
        assert_eq!(size_of::<kvm_irq_level>(), 8);
        assert_eq!(size_of::<kvm_msi>(), 32);
        assert_eq!(size_of::<kvm_userspace_memory_region>(), 32);
        assert_eq!(size_of::<kvm_dirty_log>(), 16);
        assert_eq!(size_of::<kvm_clear_dirty_log>(), 24);
        assert_eq!(size_of::<kvm_clock_data>(), 48);
        assert_eq!(size_of::<kvm_enable_cap>(), 104);
        assert_eq!(size_of::<kvm_msr_filter_range>(), 24);
        assert_eq!(size_of::<kvm_msr_filter>(), 392);
        assert_eq!(size_of::<kvm_msr_list>(), 4);

        assert_eq!(offset_of!(kvm_run, immediate_exit), 1);
        assert_eq!(offset_of!(kvm_run, exit_reason), 8);
        assert_eq!(offset_of!(kvm_run, cr8), 16);
        assert_eq!(offset_of!(kvm_run, apic_base), 24);
        assert_eq!(offset_of!(kvm_run, u), 32);
        assert_eq!(offset_of!(kvm_run, kvm_valid_regs), 288);
        assert_eq!(offset_of!(kvm_run, kvm_dirty_regs), 296);
        assert_eq!(offset_of!(kvm_run, s), 304);
        assert_eq!(offset_of!(kvm_vcpu_events, sipi_vector), 16);
        assert_eq!(offset_of!(kvm_vcpu_events, exception_has_payload), 55);
        assert_eq!(offset_of!(kvm_vcpu_events, exception_payload), 56);
        assert_eq!(offset_of!(kvm_msr_filter, ranges), 8);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_kvm_real_mode_smoke() {
        let Ok(kvm) = KvmFd::open() else {
            return;
        };
        assert_eq!(kvm.api_version().unwrap(), KVM_API_VERSION);
        let mmap_size = kvm.get_vcpu_mmap_size().unwrap();
        assert!(mmap_size >= size_of::<kvm_run>());

        let cpuid = kvm.get_supported_cpuid().unwrap();
        assert!(!cpuid.is_empty());

        let vm = kvm.create_vm().unwrap();
        vm.set_tss_addr(0xfeff_b000).unwrap();
        vm.set_identity_map_addr(0xfeff_e000).unwrap();

        // Allocate 1 page of guest RAM and write tiny real-mode code:
        //   mov al, 0x42
        //   out 0x3f8, al
        //   hlt
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED);
        let code: [u8; 7] = [
            0xb0, 0x42, // mov al, 0x42
            0xba, 0xf8, 0x03, // mov dx, 0x3f8
            0xee, // out dx, al
            0xf4, // hlt
        ];
        unsafe {
            std::ptr::copy_nonoverlapping(
                code.as_ptr(),
                mem as *mut u8,
                code.len(),
            );
        }
        vm.set_user_memory_region(&kvm_userspace_memory_region {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0x1000,
            memory_size: 4096,
            userspace_addr: mem as u64,
        })
        .unwrap();

        let vcpu = vm.create_vcpu(0, mmap_size).unwrap();
        let mut sregs = vcpu.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.set_sregs(&sregs).unwrap();

        let regs = kvm_regs { rip: 0x1000, rflags: 0x2, ..Default::default() };
        vcpu.set_regs(&regs).unwrap();

        // First exit should be OUT 0x3f8 = 0x42
        vcpu.run().unwrap();
        let run = unsafe { &*vcpu.kvm_run_ptr() };
        assert_eq!(run.exit_reason, KVM_EXIT_IO);
        let io = unsafe { run.u.io };
        assert_eq!(io.direction, KVM_EXIT_IO_OUT);
        assert_eq!(io.port, 0x3f8);
        assert_eq!(io.size, 1);
        assert_eq!(io.count, 1);
        let byte = unsafe {
            *((vcpu.kvm_run_ptr() as *const u8).add(io.data_offset as usize))
        };
        assert_eq!(byte, 0x42);

        // Second exit should be HLT
        vcpu.run().unwrap();
        let run = unsafe { &*vcpu.kvm_run_ptr() };
        assert_eq!(run.exit_reason, KVM_EXIT_HLT);

        unsafe {
            libc::munmap(mem, 4096);
        }
    }
}
