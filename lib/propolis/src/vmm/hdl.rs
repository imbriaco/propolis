// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Module responsible for communicating with the kernel's VMM.
//!
//! On illumos, communicates with the bhyve kernel controller (`/dev/vmmctl`)
//! and per-VM device (`/dev/vmm/{name}`).
//!
//! On Linux, communicates with `/dev/kvm` via `kvm_api`.

use std::fs::File;
#[cfg(not(target_os = "linux"))]
use std::io::Write;
use std::io::{Error, ErrorKind, Result};
#[cfg(not(target_os = "linux"))]
use std::os::raw::c_void;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use crate::common::PAGE_SIZE;
use crate::vmm::mem::Prot;

/// Configurable options for VMM instance creation
///
/// # Options:
/// - `force`: If a VM with the name `name` already exists, attempt
///   to destroy the VM before creating it.
/// - `use_reservoir`: Allocate guest memory (only) from the VMM reservoir.  If
/// this is enabled, and memory in excess of what is available from the
/// reservoir is requested, creation of that guest memory resource will fail.
#[derive(Default, Copy, Clone)]
pub struct CreateOpts {
    pub force: bool,
    pub use_reservoir: bool,
    pub track_dirty: bool,
}

/// Creates a new virtual machine with the provided `name`.
#[cfg(not(target_os = "linux"))]
pub(crate) fn create_vm(name: &str, opts: CreateOpts) -> Result<VmmHdl> {
    let ctl = bhyve_api::VmmCtlFd::open()?;

    let mut req = bhyve_api::vm_create_req::new(name.as_bytes())?;
    if opts.use_reservoir {
        req.flags |= bhyve_api::VCF_RESERVOIR_MEM;
    }
    if opts.track_dirty {
        req.flags |= bhyve_api::VCF_TRACK_DIRTY;
    }
    let res = unsafe { ctl.ioctl(bhyve_api::VMM_CREATE_VM, &mut req) };
    if let Err(e) = res {
        if e.kind() != ErrorKind::AlreadyExists || !opts.force {
            return Err(e);
        }

        // try to nuke(!) the existing vm
        ctl.vm_destroy(name.as_bytes()).or_else(|e| match e.kind() {
            ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        })?;

        // now attempt to create in its presumed absence
        let _ = unsafe { ctl.ioctl(bhyve_api::VMM_CREATE_VM, &mut req) }?;
    }

    // Safety: Files opened within VMM_PATH_PREFIX are VMMs, which may not be
    // truncated.
    let inner = bhyve_api::VmmFd::open(name)?;

    Ok(VmmHdl {
        inner,
        destroyed: AtomicBool::new(false),
        name: name.to_string(),
        #[cfg(test)]
        is_test_hdl: false,
    })
}

/// Creates a new KVM virtual machine on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn create_vm(name: &str, opts: CreateOpts) -> Result<VmmHdl> {
    let kvm = super::kvm::KvmVm::create(opts)?;
    Ok(VmmHdl {
        kvm: Some(kvm),
        destroyed: AtomicBool::new(false),
        name: name.to_string(),
        #[cfg(test)]
        test_file: None,
    })
}

/// A wrapper around a file which must uphold the guarantee that the underlying
/// structure may not be truncated.
pub struct VmmFile(File);

impl VmmFile {
    /// Constructs a new `VmmFile`.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that the provided file cannot be truncated.
    pub unsafe fn new(f: File) -> Self {
        VmmFile(f)
    }

    /// Accesses the VMM as a raw fd.
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// A handle to an existing virtual machine monitor.
#[cfg(not(target_os = "linux"))]
pub struct VmmHdl {
    pub(super) inner: bhyve_api::VmmFd,
    destroyed: AtomicBool,
    name: String,

    #[cfg(test)]
    /// Track if this VmmHdl belongs to a wholly fictitious Instance/Machine.
    is_test_hdl: bool,
}

/// A handle to an existing KVM virtual machine monitor on Linux.
#[cfg(target_os = "linux")]
pub struct VmmHdl {
    pub(crate) kvm: Option<Arc<super::kvm::KvmVm>>,
    destroyed: AtomicBool,
    #[allow(dead_code)]
    name: String,

    #[cfg(test)]
    test_file: Option<File>,
}

#[cfg(not(target_os = "linux"))]
impl VmmHdl {
    /// Accesses the raw file descriptor behind the VMM.
    pub fn fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
    /// Sends an ioctl to the underlying VMM.
    pub unsafe fn ioctl<T>(&self, cmd: i32, data: *mut T) -> Result<()> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::NotFound, "instance destroyed"));
        }

        #[cfg(test)]
        if self.is_test_hdl {
            // Lie about all ioctl results, since there is no real vmm resource
            // underlying this handle.
            return Ok(());
        }

        self.inner.ioctl(cmd, data)?;
        Ok(())
    }

    /// Sends an ioctl (with usize param) to the underlying VMM.
    pub fn ioctl_usize(&self, cmd: i32, data: usize) -> Result<()> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::NotFound, "instance destroyed"));
        }

        #[cfg(test)]
        if self.is_test_hdl {
            // Lie about all ioctl results, since there is no real vmm resource
            // underlying this handle.
            return Ok(());
        }

        self.inner.ioctl_usize(cmd, data)?;
        Ok(())
    }

    /// Query the API version exposed by the kernel VMM.
    pub fn api_version(&self) -> Result<u32> {
        self.inner.api_version()
    }

    pub fn create_memseg(
        &self,
        segid: i32,
        size: usize,
        segname: Option<&str>,
    ) -> Result<()> {
        let mut seg = bhyve_api::vm_memseg {
            segid,
            len: size,
            name: [0u8; bhyve_api::VM_MAX_SEG_NAMELEN],
        };
        if let Some(name) = segname {
            let name_raw = name.as_bytes();

            assert!(name_raw.len() < bhyve_api::VM_MAX_SEG_NAMELEN);
            (&mut seg.name[..]).write_all(name_raw)?;
        }
        unsafe { self.ioctl(bhyve_api::VM_ALLOC_MEMSEG, &mut seg) }
    }

    pub fn map_memseg(
        &self,
        segid: i32,
        gpa: usize,
        len: usize,
        segoff: usize,
        prot: Prot,
    ) -> Result<()> {
        assert!(segoff <= i64::MAX as usize);

        let mut map = bhyve_api::vm_memmap {
            gpa: gpa as u64,
            segid,
            segoff: segoff as i64,
            len,
            prot: i32::from(prot.bits()),
            flags: 0,
        };
        unsafe { self.ioctl(bhyve_api::VM_MMAP_MEMSEG, &mut map) }
    }

    pub fn devmem_offset(&self, segid: i32) -> Result<usize> {
        let mut devoff = bhyve_api::vm_devmem_offset { segid, offset: 0 };
        unsafe {
            self.ioctl(bhyve_api::VM_DEVMEM_GETOFFSET, &mut devoff)?;
        }

        assert!(devoff.offset >= 0);
        Ok(devoff.offset as usize)
    }

    pub fn track_dirty_pages(
        &self,
        start_gpa: u64,
        bitmap: &mut [u8],
    ) -> Result<()> {
        let mut tracker = bhyve_api::vmm_dirty_tracker {
            vdt_start_gpa: start_gpa,
            vdt_len: page_bitmap_len(&bitmap),
            vdt_pfns: bitmap.as_mut_ptr() as *mut c_void,
        };
        unsafe { self.ioctl(bhyve_api::VM_TRACK_DIRTY_PAGES, &mut tracker) }
    }

    pub fn set_dirty_pages(&self, start_gpa: u64, bitmap: &[u8]) -> Result<()> {
        if !self.can_npt_operate() {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "VmmHdl::set_dirty_pages requires bhyve v17 or later",
            ));
        }

        let mut npt_op = bhyve_api::vm_npt_operation {
            vno_gpa: start_gpa,
            vno_len: page_bitmap_len(bitmap) as u64,
            vno_operation: bhyve_api::VNO_OP_SET_DIRTY
                | bhyve_api::VNO_FLAG_BITMAP_IN,
            vno_bitmap: bitmap.as_ptr() as *mut _,
        };
        unsafe { self.ioctl(bhyve_api::VM_NPT_OPERATION, &mut npt_op) }
    }

    pub fn can_npt_operate(&self) -> bool {
        self.api_version()
            .map(|v| v >= bhyve_api::ApiVersion::V17)
            .unwrap_or(false)
    }

    pub fn rtc_settime(&self, time: Duration) -> Result<()> {
        self.inner.rtc_settime(time)
    }
    pub fn rtc_write(&self, offset: u8, value: u8) -> Result<()> {
        let mut data =
            bhyve_api::vm_rtc_data { offset: i32::from(offset), value };
        unsafe { self.ioctl(bhyve_api::VM_RTC_WRITE, &mut data) }
    }
    pub fn rtc_read(&self, offset: u8) -> Result<u8> {
        let mut data =
            bhyve_api::vm_rtc_data { offset: i32::from(offset), value: 0 };
        unsafe {
            self.ioctl(bhyve_api::VM_RTC_READ, &mut data)?;
        }
        Ok(data.value)
    }

    pub fn isa_assert_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        let mut data = bhyve_api::vm_isa_irq {
            atpic_irq: i32::from(pic_irq),
            ioapic_irq: ioapic_irq.map(i32::from).unwrap_or(-1),
        };
        unsafe { self.ioctl(bhyve_api::VM_ISA_ASSERT_IRQ, &mut data) }
    }
    pub fn isa_deassert_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        let mut data = bhyve_api::vm_isa_irq {
            atpic_irq: i32::from(pic_irq),
            ioapic_irq: ioapic_irq.map(i32::from).unwrap_or(-1),
        };
        unsafe { self.ioctl(bhyve_api::VM_ISA_DEASSERT_IRQ, &mut data) }
    }
    pub fn isa_pulse_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        let mut data = bhyve_api::vm_isa_irq {
            atpic_irq: i32::from(pic_irq),
            ioapic_irq: ioapic_irq.map(i32::from).unwrap_or(-1),
        };
        unsafe { self.ioctl(bhyve_api::VM_ISA_PULSE_IRQ, &mut data) }
    }
    #[allow(unused)]
    pub fn isa_set_trigger_mode(
        &self,
        vec: u8,
        level_mode: bool,
    ) -> Result<()> {
        let mut data = bhyve_api::vm_isa_irq_trigger {
            atpic_irq: i32::from(vec),
            trigger: if level_mode { 1 } else { 0 },
        };
        unsafe { self.ioctl(bhyve_api::VM_ISA_SET_IRQ_TRIGGER, &mut data) }
    }

    #[allow(unused)]
    pub fn ioapic_assert_irq(&self, irq: u8) -> Result<()> {
        let mut data = bhyve_api::vm_ioapic_irq { irq: i32::from(irq) };
        unsafe { self.ioctl(bhyve_api::VM_IOAPIC_ASSERT_IRQ, &mut data) }
    }
    #[allow(unused)]
    pub fn ioapic_deassert_irq(&self, irq: u8) -> Result<()> {
        let mut data = bhyve_api::vm_ioapic_irq { irq: i32::from(irq) };
        unsafe { self.ioctl(bhyve_api::VM_IOAPIC_DEASSERT_IRQ, &mut data) }
    }
    #[allow(unused)]
    pub fn ioapic_pulse_irq(&self, irq: u8) -> Result<()> {
        let mut data = bhyve_api::vm_ioapic_irq { irq: i32::from(irq) };
        unsafe { self.ioctl(bhyve_api::VM_IOAPIC_PULSE_IRQ, &mut data) }
    }
    #[allow(unused)]
    pub fn ioapic_pin_count(&self) -> Result<u8> {
        let mut data = 0u32;
        unsafe {
            self.ioctl(bhyve_api::VM_IOAPIC_PINCOUNT, &mut data)?;
        }
        Ok(data as u8)
    }

    pub fn lapic_msi(&self, addr: u64, msg: u64) -> Result<()> {
        let mut data = bhyve_api::vm_lapic_msi { msg, addr };
        unsafe { self.ioctl(bhyve_api::VM_LAPIC_MSI, &mut data) }
    }

    pub fn pmtmr_locate(&self, port: u16) -> Result<()> {
        unsafe { self.ioctl(bhyve_api::VM_PMTMR_LOCATE, port as *mut usize) }
    }

    pub fn suspend(
        &self,
        how: bhyve_api::vm_suspend_how,
        source: Option<i32>,
    ) -> Result<()> {
        let mut data = bhyve_api::vm_suspend {
            how: how as u32,
            source: source.unwrap_or(-1),
        };
        unsafe { self.ioctl(bhyve_api::VM_SUSPEND, &mut data) }
    }

    pub fn max_vcpus(&self) -> Result<u16> {
        let mut topo = bhyve_api::vm_cpu_topology::default();
        unsafe { self.ioctl(bhyve_api::VM_GET_TOPOLOGY, &mut topo) }?;
        Ok(topo.maxcpus)
    }

    pub fn reinit(&self, force_suspend: bool) -> Result<()> {
        let mut data = bhyve_api::vm_reinit { flags: 0 };
        if force_suspend {
            data.flags |= bhyve_api::VM_REINIT_F_FORCE_SUSPEND;
        }
        unsafe { self.ioctl(bhyve_api::VM_REINIT, &mut data) }
    }

    pub fn pause(&self) -> Result<()> {
        self.ioctl_usize(bhyve_api::VM_PAUSE, 0)
    }

    pub fn resume(&self) -> Result<()> {
        self.ioctl_usize(bhyve_api::VM_RESUME, 0)
    }

    pub fn destroy(&self) -> Result<()> {
        if self.destroyed.swap(true, Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::NotFound, "already destroyed"));
        }

        if let Ok(_) = self.inner.ioctl_usize(bhyve_api::VM_DESTROY_SELF, 0) {
            return Ok(());
        }

        let ctl = bhyve_api::VmmCtlFd::open()?;
        ctl.vm_destroy(self.name.as_bytes()).or_else(|e| match e.kind() {
            ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        })
    }

    pub fn set_autodestruct(&self, enable_autodestruct: bool) -> Result<()> {
        self.ioctl_usize(
            bhyve_api::VM_SET_AUTODESTRUCT,
            usize::from(enable_autodestruct),
        )
    }

    pub fn data_op(
        &self,
        class: u16,
        version: u16,
    ) -> bhyve_api::VmmDataOp<'_> {
        self.inner.data_op(class, version)
    }
}

#[cfg(target_os = "linux")]
impl VmmHdl {
    fn check_live(&self) -> Result<Option<&Arc<super::kvm::KvmVm>>> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::NotFound, "instance destroyed"));
        }
        Ok(self.kvm.as_ref())
    }

    pub(crate) fn kvm_vm(&self) -> Result<Option<&Arc<super::kvm::KvmVm>>> {
        self.check_live()
    }

    /// Accesses the raw file descriptor behind the VMM.
    pub fn fd(&self) -> RawFd {
        if let Some(ref kvm) = self.kvm {
            return kvm.vm_fd.as_raw_fd();
        }
        #[cfg(test)]
        if let Some(ref f) = self.test_file {
            return f.as_raw_fd();
        }
        -1
    }

    /// Query the API version exposed by the kernel VMM.
    pub fn api_version(&self) -> Result<u32> {
        if self.kvm.is_some() {
            Ok(kvm_api::KVM_API_VERSION)
        } else {
            Ok(kvm_api::KVM_API_VERSION)
        }
    }

    /// Allocate a memory segment (no-op on KVM; handled in `PhysMap`).
    pub fn create_memseg(
        &self,
        _segid: i32,
        _size: usize,
        _segname: Option<&str>,
    ) -> Result<()> {
        let _ = self.check_live()?;
        Ok(())
    }

    /// Map a memory segment (handled via `register_kvm_memslot` on KVM).
    pub fn map_memseg(
        &self,
        _segid: i32,
        _gpa: usize,
        _len: usize,
        _segoff: usize,
        _prot: Prot,
    ) -> Result<()> {
        let _ = self.check_live()?;
        Ok(())
    }

    pub fn devmem_offset(&self, _segid: i32) -> Result<usize> {
        let _ = self.check_live()?;
        Ok(0)
    }

    pub(crate) fn register_kvm_memslot(
        &self,
        segid: i32,
        gpa: usize,
        size: usize,
        userspace_addr: usize,
        is_rom: bool,
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.register_memslot(segid, gpa, size, userspace_addr, is_rom)?;
        }
        Ok(())
    }

    pub(crate) fn unregister_kvm_memslots(&self) {
        if let Some(ref kvm) = self.kvm {
            kvm.unregister_all_memslots();
        }
    }

    pub fn track_dirty_pages(
        &self,
        start_gpa: u64,
        bitmap: &mut [u8],
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.track_dirty_pages(start_gpa, bitmap)?;
        }
        Ok(())
    }

    pub fn set_dirty_pages(&self, start_gpa: u64, bitmap: &[u8]) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.set_dirty_pages(start_gpa, bitmap)?;
        }
        Ok(())
    }

    pub fn can_npt_operate(&self) -> bool {
        true
    }

    pub fn rtc_settime(&self, time: Duration) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.rtc.lock().unwrap().set_time(time);
        }
        Ok(())
    }

    pub fn rtc_write(&self, offset: u8, value: u8) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.rtc.lock().unwrap().write_cmos(offset, value);
        }
        Ok(())
    }

    pub fn rtc_read(&self, offset: u8) -> Result<u8> {
        if let Some(kvm) = self.check_live()? {
            Ok(kvm.rtc.lock().unwrap().read_cmos(offset))
        } else {
            Ok(0)
        }
    }

    pub(crate) fn rtc_pio_rw(&self, port: u16, rwo: crate::common::RWOp) {
        if let Some(ref kvm) = self.kvm {
            kvm.rtc.lock().unwrap().pio_rw(port, rwo);
        }
    }

    pub(crate) fn pmtimer_read_u32(&self) -> u32 {
        if let Some(ref kvm) = self.kvm {
            kvm.pmtimer.lock().unwrap().read_u32()
        } else {
            0
        }
    }

    pub(crate) fn hpet_mmio_rw(&self, rwo: crate::common::RWOp) {
        if let Some(ref kvm) = self.kvm {
            kvm.hpet.lock().unwrap().mmio_rw(rwo);
        }
    }

    pub(crate) fn enable_hyperv_msr_exits(&self) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.enable_hyperv_msr_exits()?;
        }
        Ok(())
    }

    pub fn isa_assert_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.isa_irq_line(pic_irq, ioapic_irq, true)?;
        }
        Ok(())
    }

    pub fn isa_deassert_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.isa_irq_line(pic_irq, ioapic_irq, false)?;
        }
        Ok(())
    }

    pub fn isa_pulse_irq(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.isa_irq_line(pic_irq, ioapic_irq, true)?;
            kvm.isa_irq_line(pic_irq, ioapic_irq, false)?;
        }
        Ok(())
    }

    #[allow(unused)]
    pub fn isa_set_trigger_mode(
        &self,
        _vec: u8,
        _level_mode: bool,
    ) -> Result<()> {
        let _ = self.check_live()?;
        Ok(())
    }

    #[allow(unused)]
    pub fn ioapic_assert_irq(&self, irq: u8) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.vm_fd.irq_line(u32::from(irq), true)?;
        }
        Ok(())
    }

    #[allow(unused)]
    pub fn ioapic_deassert_irq(&self, irq: u8) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.vm_fd.irq_line(u32::from(irq), false)?;
        }
        Ok(())
    }

    #[allow(unused)]
    pub fn ioapic_pulse_irq(&self, irq: u8) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.vm_fd.irq_line(u32::from(irq), true)?;
            kvm.vm_fd.irq_line(u32::from(irq), false)?;
        }
        Ok(())
    }

    #[allow(unused)]
    pub fn ioapic_pin_count(&self) -> Result<u8> {
        let _ = self.check_live()?;
        Ok(kvm_api::KVM_IOAPIC_NUM_PINS as u8)
    }

    pub fn lapic_msi(&self, addr: u64, msg: u64) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.lapic_msi(addr, msg)?;
        }
        Ok(())
    }

    pub fn pmtmr_locate(&self, port: u16) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.pmtimer.lock().unwrap().locate(port);
        }
        Ok(())
    }

    pub fn suspend(
        &self,
        how: bhyve_api::vm_suspend_how,
        source: Option<i32>,
    ) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.suspend(how, source)?;
        }
        Ok(())
    }

    pub fn max_vcpus(&self) -> Result<u16> {
        if let Some(kvm) = self.check_live()? {
            kvm.max_vcpus()
        } else {
            Ok(255)
        }
    }

    pub fn reinit(&self, _force_suspend: bool) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.reinit()?;
        }
        Ok(())
    }

    pub fn pause(&self) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.pause()?;
        }
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        if let Some(kvm) = self.check_live()? {
            kvm.resume()?;
        }
        Ok(())
    }

    pub fn destroy(&self) -> Result<()> {
        if self.destroyed.swap(true, Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::NotFound, "already destroyed"));
        }
        if let Some(ref kvm) = self.kvm {
            kvm.kick_all_vcpus();
        }
        Ok(())
    }

    pub fn set_autodestruct(&self, _enable_autodestruct: bool) -> Result<()> {
        let _ = self.check_live()?;
        Ok(())
    }
}

#[cfg(all(test, not(target_os = "linux")))]
impl VmmHdl {
    /// Build a VmmHdl instance suitable for unit tests, but nothing else, since
    /// it will not be backed by any real vmm resources.
    pub(crate) fn new_test(mem_size: usize) -> Result<Self> {
        use tempfile::tempfile;
        let fp = tempfile()?;
        fp.set_len(mem_size as u64).unwrap();
        let inner = unsafe { bhyve_api::VmmFd::new_raw(fp) };
        Ok(Self {
            inner,
            destroyed: AtomicBool::new(false),
            name: "TEST-ONLY VMM INSTANCE".to_string(),
            is_test_hdl: true,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
impl VmmHdl {
    /// Build a VmmHdl instance suitable for unit tests, backed by a tempfile
    /// rather than `/dev/kvm`.
    pub(crate) fn new_test(mem_size: usize) -> Result<Self> {
        use tempfile::tempfile;
        let fp = tempfile()?;
        fp.set_len(mem_size as u64).unwrap();
        Ok(Self {
            kvm: None,
            destroyed: AtomicBool::new(false),
            name: "TEST-ONLY VMM INSTANCE".to_string(),
            test_file: Some(fp),
        })
    }
}

#[cfg(not(target_os = "linux"))]
pub fn query_reservoir() -> Result<bhyve_api::vmm_resv_query> {
    let ctl = bhyve_api::VmmCtlFd::open()?;
    let mut data = bhyve_api::vmm_resv_query::default();
    let _ = unsafe { ctl.ioctl(bhyve_api::VMM_RESV_QUERY, &mut data) }?;
    Ok(data)
}

#[cfg(target_os = "linux")]
pub fn query_reservoir() -> Result<bhyve_api::vmm_resv_query> {
    Err(Error::new(
        ErrorKind::Unsupported,
        "VMM memory reservoir is not used on Linux KVM",
    ))
}

#[cfg(not(target_os = "linux"))]
fn page_bitmap_len(bitmap: &[u8]) -> usize {
    bitmap.len() * 8 * PAGE_SIZE
}
