// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux KVM virtual machine backend for Propolis.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use kvm_api::{
    kvm_clock_data, kvm_enable_cap, kvm_irqchip, kvm_irqchip_chip, kvm_msi,
    kvm_msr_filter, kvm_msr_filter_range, kvm_pit_config, kvm_pit_state2,
    kvm_userspace_memory_region, KvmFd, VmFd, KVM_API_VERSION,
    KVM_CAP_GET_TSC_KHZ, KVM_CAP_MAX_VCPUS, KVM_CAP_MAX_VCPU_ID,
    KVM_CAP_TSC_CONTROL, KVM_CAP_X2APIC_API, KVM_CAP_X86_MSR_FILTER,
    KVM_CAP_X86_USER_SPACE_MSR, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER,
    KVM_IRQCHIP_PIC_SLAVE, KVM_MEM_LOG_DIRTY_PAGES, KVM_MEM_READONLY,
    KVM_MSR_EXIT_REASON_FILTER, KVM_MSR_FILTER_DEFAULT_ALLOW,
    KVM_MSR_FILTER_READ, KVM_MSR_FILTER_WRITE, KVM_PIT_SPEAKER_DUMMY,
    KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK, KVM_X2APIC_API_USE_32BIT_IDS,
};

use crate::common::PAGE_SIZE;
use crate::exits::{Suspend, SuspendDetail};
use crate::vmm::time::VmTimeData;
use crate::vmm::CreateOpts;

pub(crate) mod devices;
pub(crate) mod vcpu;

pub(crate) use devices::{KvmHpet, KvmPmTimer, KvmRtc};
pub(crate) use vcpu::KvmVcpu;

/// GPA for Intel VT-x 3-page TSS (sits safely between LAPIC at 0xfee0_0000 and
/// up to 16 MiB ROM at 0xff00_0000).
const KVM_TSS_ADDR: u64 = 0xfeff_b000;
/// GPA for Intel VT-x 1-page identity map.
const KVM_IDENTITY_MAP_ADDR: u64 = 0xfeff_e000;

struct KvmMemSlot {
    slot: u32,
    gpa: u64,
    size: u64,
    userspace_addr: u64,
    is_rom: bool,
    dirty_logging: bool,
    /// Per-slot cached dirty page bitmap (1 bit per 4 KiB page) to preserve
    /// dirty bits across partial-range queries and `set_dirty_pages` re-dirtying.
    dirty_cache: Vec<u8>,
}

pub(crate) struct KvmVm {
    pub(crate) kvm_fd: KvmFd,
    pub(crate) vm_fd: VmFd,
    pub(crate) vcpu_mmap_size: usize,
    track_dirty: bool,
    vcpus: RwLock<BTreeMap<i32, Arc<KvmVcpu>>>,
    memslots: Mutex<Vec<KvmMemSlot>>,
    suspend: Mutex<Option<SuspendDetail>>,
    paused: AtomicBool,
    saved_clock: Mutex<Option<kvm_clock_data>>,
    boot_hrtime: AtomicI64,

    // Initial in-kernel chipset state captured right after creation so
    // `reinit()` can reset KVM's PIC, IOAPIC, and PIT2 cleanly.
    initial_pic_master: kvm_irqchip,
    initial_pic_slave: kvm_irqchip,
    initial_ioapic: kvm_irqchip,
    initial_pit2: kvm_pit_state2,

    // Userspace devices that bhyve provides in-kernel but KVM does not.
    pub(crate) rtc: Mutex<KvmRtc>,
    pub(crate) pmtimer: Mutex<KvmPmTimer>,
    pub(crate) hpet: Mutex<KvmHpet>,
}

impl KvmVm {
    pub(crate) fn create(opts: CreateOpts) -> Result<Arc<Self>> {
        let kvm_fd = KvmFd::open()?;
        let ver = kvm_fd.api_version()?;
        if ver != KVM_API_VERSION {
            return Err(Error::new(
                ErrorKind::Unsupported,
                format!(
                    "unsupported KVM API version {ver} (expected {KVM_API_VERSION})"
                ),
            ));
        }

        let vcpu_mmap_size = kvm_fd.get_vcpu_mmap_size()?;
        let vm_fd = kvm_fd.create_vm()?;

        // Configure TSS and identity map addresses (required on Intel VT-x,
        // harmless on AMD SVM).
        vm_fd.set_tss_addr(KVM_TSS_ADDR)?;
        vm_fd.set_identity_map_addr(KVM_IDENTITY_MAP_ADDR)?;

        // Enable 32-bit x2APIC IDs if supported (needed for sparse / >255 vCPU
        // IDs and extended MSI destination IDs).
        if vm_fd.check_extension(KVM_CAP_X2APIC_API).unwrap_or(0) > 0 {
            let cap = kvm_enable_cap {
                cap: KVM_CAP_X2APIC_API,
                flags: 0,
                args: [
                    KVM_X2APIC_API_USE_32BIT_IDS
                        | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK,
                    0,
                    0,
                    0,
                ],
                pad: [0; 64],
            };
            let _ = vm_fd.enable_cap(&cap);
        }

        // Enable filtered userspace MSR exits so Hyper-V enlightenment MSRs can
        // be trapped to Propolis userspace when requested.
        if vm_fd.check_extension(KVM_CAP_X86_USER_SPACE_MSR).unwrap_or(0) > 0 {
            let cap = kvm_enable_cap {
                cap: KVM_CAP_X86_USER_SPACE_MSR,
                flags: 0,
                args: [KVM_MSR_EXIT_REASON_FILTER, 0, 0, 0],
                pad: [0; 64],
            };
            let _ = vm_fd.enable_cap(&cap);
        }

        // Create in-kernel PIC, IOAPIC, LAPIC, and 8254 PIT (with port 0x61
        // speaker dummy).
        vm_fd.create_irqchip()?;
        let pit_cfg = kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            ..Default::default()
        };
        vm_fd.create_pit2(&pit_cfg)?;

        let initial_pic_master = vm_fd.get_irqchip(KVM_IRQCHIP_PIC_MASTER)?;
        let initial_pic_slave = vm_fd.get_irqchip(KVM_IRQCHIP_PIC_SLAVE)?;
        let initial_ioapic = vm_fd.get_irqchip(KVM_IRQCHIP_IOAPIC)?;
        let initial_pit2 = vm_fd.get_pit2()?;

        Ok(Arc::new(Self {
            kvm_fd,
            vm_fd,
            vcpu_mmap_size,
            track_dirty: opts.track_dirty,
            vcpus: RwLock::new(BTreeMap::new()),
            memslots: Mutex::new(Vec::new()),
            suspend: Mutex::new(None),
            paused: AtomicBool::new(false),
            saved_clock: Mutex::new(None),
            boot_hrtime: AtomicI64::new(devices::host_monotonic_ns()),
            initial_pic_master,
            initial_pic_slave,
            initial_ioapic,
            initial_pit2,
            rtc: Mutex::new(KvmRtc::new()),
            pmtimer: Mutex::new(KvmPmTimer::new()),
            hpet: Mutex::new(KvmHpet::new()),
        }))
    }

    /// Enable userspace MSR exits for the Hyper-V MSR range (`0x4000_0000..=0x4000_00ff`)
    /// so Propolis's Hyper-V enlightenment can service them directly.
    pub(crate) fn enable_hyperv_msr_exits(&self) -> Result<()> {
        if self.vm_fd.check_extension(KVM_CAP_X86_MSR_FILTER).unwrap_or(0) <= 0
        {
            return Ok(());
        }
        // Bitmap of 32 bytes (256 MSRs starting at 0x4000_0000) all zeroes:
        // 0 = deny in-kernel (exit to userspace), with DEFAULT_ALLOW for all
        // other MSRs.
        let mut bitmap = [0u8; 32];
        let mut filter = kvm_msr_filter {
            flags: KVM_MSR_FILTER_DEFAULT_ALLOW,
            ..Default::default()
        };
        filter.ranges[0] = kvm_msr_filter_range {
            flags: KVM_MSR_FILTER_READ | KVM_MSR_FILTER_WRITE,
            nmsrs: 256,
            base: 0x4000_0000,
            bitmap: bitmap.as_mut_ptr(),
        };
        self.vm_fd.set_msr_filter(&filter)
    }

    pub(crate) fn max_vcpus(&self) -> Result<u16> {
        let cap = self
            .kvm_fd
            .check_extension(KVM_CAP_MAX_VCPU_ID)
            .ok()
            .filter(|&v| v > 0)
            .or_else(|| {
                self.kvm_fd
                    .check_extension(KVM_CAP_MAX_VCPUS)
                    .ok()
                    .filter(|&v| v > 0)
            })
            .unwrap_or(255);
        Ok(u16::try_from(cap).unwrap_or(u16::MAX))
    }

    pub(crate) fn get_or_create_vcpu(&self, id: i32) -> Result<Arc<KvmVcpu>> {
        if let Some(v) = self.vcpus.read().unwrap().get(&id) {
            return Ok(Arc::clone(v));
        }
        let mut map = self.vcpus.write().unwrap();
        if let Some(v) = map.get(&id) {
            return Ok(Arc::clone(v));
        }
        let vcpu = Arc::new(KvmVcpu::create(self, id)?);
        map.insert(id, Arc::clone(&vcpu));
        Ok(vcpu)
    }

    pub(crate) fn register_memslot(
        &self,
        segid: i32,
        gpa: usize,
        size: usize,
        userspace_addr: usize,
        is_rom: bool,
    ) -> Result<()> {
        let dirty_logging = !is_rom && self.track_dirty;
        let mut flags = 0u32;
        if is_rom {
            flags |= KVM_MEM_READONLY;
        }
        if dirty_logging {
            flags |= KVM_MEM_LOG_DIRTY_PAGES;
        }

        let region = kvm_userspace_memory_region {
            slot: segid as u32,
            flags,
            guest_phys_addr: gpa as u64,
            memory_size: size as u64,
            userspace_addr: userspace_addr as u64,
        };
        self.vm_fd.set_user_memory_region(&region)?;

        let npages = size.div_ceil(PAGE_SIZE);
        let bitmap_bytes = npages.div_ceil(8);
        let mut slots = self.memslots.lock().unwrap();
        if let Some(existing) =
            slots.iter_mut().find(|s| s.slot == segid as u32)
        {
            existing.gpa = gpa as u64;
            existing.size = size as u64;
            existing.userspace_addr = userspace_addr as u64;
            existing.is_rom = is_rom;
            existing.dirty_logging = dirty_logging;
            existing.dirty_cache = vec![0u8; bitmap_bytes];
        } else {
            slots.push(KvmMemSlot {
                slot: segid as u32,
                gpa: gpa as u64,
                size: size as u64,
                userspace_addr: userspace_addr as u64,
                is_rom,
                dirty_logging,
                dirty_cache: vec![0u8; bitmap_bytes],
            });
        }
        Ok(())
    }

    pub(crate) fn unregister_all_memslots(&self) {
        let mut slots = self.memslots.lock().unwrap();
        for s in slots.drain(..) {
            let region = kvm_userspace_memory_region {
                slot: s.slot,
                flags: 0,
                guest_phys_addr: s.gpa,
                memory_size: 0,
                userspace_addr: s.userspace_addr,
            };
            let _ = self.vm_fd.set_user_memory_region(&region);
        }
    }

    pub(crate) fn track_dirty_pages(
        &self,
        start_gpa: u64,
        bitmap: &mut [u8],
    ) -> Result<()> {
        bitmap.fill(0);
        let req_pages = bitmap.len() * 8;
        let end_gpa = start_gpa.saturating_add((req_pages * PAGE_SIZE) as u64);

        let mut slots = self.memslots.lock().unwrap();
        for slot in slots.iter_mut() {
            if slot.is_rom || !slot.dirty_logging {
                continue;
            }
            let slot_end = slot.gpa.saturating_add(slot.size);
            if slot_end <= start_gpa || slot.gpa >= end_gpa {
                continue;
            }

            // KVM_GET_DIRTY_LOG requires buffer size rounded up to u64 boundary.
            let raw_len = (slot.dirty_cache.len() + 7) & !7;
            let mut raw = vec![0u8; raw_len];
            self.vm_fd.get_dirty_log(slot.slot, &mut raw)?;
            for (dst, &src) in slot.dirty_cache.iter_mut().zip(raw.iter()) {
                *dst |= src;
            }

            // Copy overlapping page bits into caller's bitmap and clear them
            // from the slot cache.
            let ov_start = start_gpa.max(slot.gpa);
            let ov_end = end_gpa.min(slot_end);
            let count = ((ov_end - ov_start) as usize) / PAGE_SIZE;
            let dst_base = ((ov_start - start_gpa) as usize) / PAGE_SIZE;
            let src_base = ((ov_start - slot.gpa) as usize) / PAGE_SIZE;

            for i in 0..count {
                let sp = src_base + i;
                let sbyte = sp / 8;
                let sbit = 1u8 << (sp % 8);
                if slot.dirty_cache[sbyte] & sbit != 0 {
                    slot.dirty_cache[sbyte] &= !sbit;
                    let dp = dst_base + i;
                    bitmap[dp / 8] |= 1u8 << (dp % 8);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn set_dirty_pages(
        &self,
        start_gpa: u64,
        bitmap: &[u8],
    ) -> Result<()> {
        let req_pages = bitmap.len() * 8;
        let end_gpa = start_gpa.saturating_add((req_pages * PAGE_SIZE) as u64);

        let mut slots = self.memslots.lock().unwrap();
        for slot in slots.iter_mut() {
            if slot.is_rom || !slot.dirty_logging {
                continue;
            }
            let slot_end = slot.gpa.saturating_add(slot.size);
            if slot_end <= start_gpa || slot.gpa >= end_gpa {
                continue;
            }
            let ov_start = start_gpa.max(slot.gpa);
            let ov_end = end_gpa.min(slot_end);
            let count = ((ov_end - ov_start) as usize) / PAGE_SIZE;
            let src_base = ((ov_start - start_gpa) as usize) / PAGE_SIZE;
            let dst_base = ((ov_start - slot.gpa) as usize) / PAGE_SIZE;

            for i in 0..count {
                let sp = src_base + i;
                if bitmap[sp / 8] & (1u8 << (sp % 8)) != 0 {
                    let dp = dst_base + i;
                    slot.dirty_cache[dp / 8] |= 1u8 << (dp % 8);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn isa_irq_line(
        &self,
        pic_irq: u8,
        ioapic_irq: Option<u8>,
        level: bool,
    ) -> Result<()> {
        self.vm_fd.irq_line(u32::from(pic_irq), level)?;
        if let Some(io) = ioapic_irq {
            if io != pic_irq {
                self.vm_fd.irq_line(u32::from(io), level)?;
            }
        }
        Ok(())
    }

    pub(crate) fn lapic_msi(&self, addr: u64, msg: u64) -> Result<()> {
        // Support both standard 8-bit xAPIC destination IDs and 15-bit
        // extended destination IDs (bits 11:5 of address_lo -> bits 14:8 of
        // dest ID). With KVM_CAP_X2APIC_API (USE_32BIT_IDS), Linux KVM computes
        // dest_id = ((address_lo >> 12) & 0xff) | (address_hi & 0xffff_ff00)
        // and rejects non-zero bits in address_hi[7:0] with -EINVAL.
        let mut addr_lo = addr as u32;
        let mut addr_hi = (addr >> 32) as u32;
        let ext_dest = (addr_lo >> 5) & 0x7f;
        if addr_hi == 0 && ext_dest != 0 {
            addr_hi = ext_dest << 8;
            addr_lo &= !(0x7f << 5);
        }
        let msi = kvm_msi {
            address_lo: addr_lo,
            address_hi: addr_hi,
            data: msg as u32,
            flags: 0,
            devid: 0,
            pad: [0; 12],
        };
        let _ = self.vm_fd.signal_msi(&msi)?;
        Ok(())
    }

    pub(crate) fn suspend(
        &self,
        how: bhyve_api::vm_suspend_how,
        source: Option<i32>,
    ) -> Result<()> {
        let kind = match how {
            bhyve_api::vm_suspend_how::VM_SUSPEND_RESET => Suspend::Reset,
            bhyve_api::vm_suspend_how::VM_SUSPEND_POWEROFF
            | bhyve_api::vm_suspend_how::VM_SUSPEND_HALT => Suspend::Halt,
            bhyve_api::vm_suspend_how::VM_SUSPEND_TRIPLEFAULT => {
                Suspend::TripleFault(source.unwrap_or(-1))
            }
            bhyve_api::vm_suspend_how::VM_SUSPEND_NONE => {
                *self.suspend.lock().unwrap() = None;
                return Ok(());
            }
        };
        let when =
            Duration::from_nanos(devices::host_monotonic_ns().max(0) as u64);
        *self.suspend.lock().unwrap() = Some(SuspendDetail { kind, when });
        self.kick_all_vcpus();
        Ok(())
    }

    pub(crate) fn suspend_detail(&self) -> Option<SuspendDetail> {
        *self.suspend.lock().unwrap()
    }

    pub(crate) fn kick_all_vcpus(&self) {
        for vcpu in self.vcpus.read().unwrap().values() {
            let _ = vcpu.barrier();
        }
    }

    pub(crate) fn pause(&self) -> Result<()> {
        if !self.paused.swap(true, Ordering::SeqCst) {
            if let Ok(clk) = self.vm_fd.get_clock() {
                *self.saved_clock.lock().unwrap() = Some(clk);
            }
            self.rtc.lock().unwrap().pause();
            self.pmtimer.lock().unwrap().pause();
            self.hpet.lock().unwrap().pause();
        }
        Ok(())
    }

    pub(crate) fn resume(&self) -> Result<()> {
        if self.paused.swap(false, Ordering::SeqCst) {
            if let Some(mut clk) = self.saved_clock.lock().unwrap().take() {
                // Only `clock` is valid to pass back to KVM_SET_CLOCK with
                // flags = 0.
                clk.flags = 0;
                let _ = self.vm_fd.set_clock(&clk);
            }
            self.rtc.lock().unwrap().resume();
            self.pmtimer.lock().unwrap().resume();
            self.hpet.lock().unwrap().resume();
        }
        Ok(())
    }

    pub(crate) fn reinit(&self) -> Result<()> {
        *self.suspend.lock().unwrap() = None;
        self.vm_fd.set_irqchip(&self.initial_pic_master)?;
        self.vm_fd.set_irqchip(&self.initial_pic_slave)?;
        self.vm_fd.set_irqchip(&self.initial_ioapic)?;
        self.vm_fd.set_pit2(&self.initial_pit2)?;
        self.pmtimer.lock().unwrap().reset();
        self.hpet.lock().unwrap().reset();
        self.boot_hrtime.store(devices::host_monotonic_ns(), Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn boot_hrtime(&self) -> i64 {
        self.boot_hrtime.load(Ordering::Acquire)
    }

    pub(crate) fn export_time_data(&self) -> Result<VmTimeData> {
        let hrtime = devices::host_monotonic_ns();
        let (hres_sec, hres_ns) = devices::host_realtime();
        let boot_hrtime = self.boot_hrtime();

        let (guest_freq, guest_tsc) = {
            let vcpus = self.vcpus.read().unwrap();
            if let Some(bsp) = vcpus.get(&0).or_else(|| vcpus.values().next()) {
                let khz = if self
                    .kvm_fd
                    .check_extension(KVM_CAP_GET_TSC_KHZ)
                    .unwrap_or(0)
                    > 0
                {
                    bsp.fd.get_tsc_khz().ok().map(|k| u64::from(k) * 1000)
                } else {
                    None
                };
                let freq = khz.unwrap_or(1_000_000_000);
                let tsc = bsp.read_tsc().unwrap_or(0);
                (freq, tsc)
            } else {
                (1_000_000_000, 0)
            }
        };

        Ok(VmTimeData {
            guest_freq,
            guest_tsc,
            hrtime,
            hres_sec,
            hres_ns,
            boot_hrtime,
        })
    }

    pub(crate) fn import_time_data(&self, info: VmTimeData) -> Result<()> {
        self.boot_hrtime.store(info.boot_hrtime, Ordering::SeqCst);
        let has_tsc_ctl =
            self.kvm_fd.check_extension(KVM_CAP_TSC_CONTROL).unwrap_or(0) > 0;
        let khz = (info.guest_freq / 1000).clamp(1, u64::from(u32::MAX)) as u32;
        for vcpu in self.vcpus.read().unwrap().values() {
            if has_tsc_ctl && info.guest_freq > 0 {
                let _ = vcpu.fd.set_tsc_khz(khz);
            }
            let _ = vcpu.write_tsc(info.guest_tsc);
        }
        Ok(())
    }

    pub(crate) fn read_pic(
        &self,
    ) -> Result<crate::hw::bhyve::atpic::migrate::AtPicV1> {
        let m = self.vm_fd.get_irqchip(KVM_IRQCHIP_PIC_MASTER)?;
        let s = self.vm_fd.get_irqchip(KVM_IRQCHIP_PIC_SLAVE)?;
        Ok(unsafe { devices::pic_from_kvm(&m.chip.pic, &s.chip.pic) })
    }

    pub(crate) fn write_pic(
        &self,
        state: &crate::hw::bhyve::atpic::migrate::AtPicV1,
    ) -> Result<()> {
        let (m, s) = devices::pic_to_kvm(state);
        self.vm_fd.set_irqchip(&kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_MASTER,
            pad: 0,
            chip: kvm_irqchip_chip { pic: m },
        })?;
        self.vm_fd.set_irqchip(&kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_SLAVE,
            pad: 0,
            chip: kvm_irqchip_chip { pic: s },
        })
    }

    pub(crate) fn read_ioapic(
        &self,
    ) -> Result<crate::hw::bhyve::ioapic::migrate::IoApicV1> {
        let ioapic = self.vm_fd.get_irqchip(KVM_IRQCHIP_IOAPIC)?;
        Ok(unsafe { devices::ioapic_from_kvm(&ioapic.chip.ioapic) })
    }

    pub(crate) fn write_ioapic(
        &self,
        state: &crate::hw::bhyve::ioapic::migrate::IoApicV1,
    ) -> Result<()> {
        let k = devices::ioapic_to_kvm(state);
        self.vm_fd.set_irqchip(&kvm_irqchip {
            chip_id: KVM_IRQCHIP_IOAPIC,
            pad: 0,
            chip: kvm_irqchip_chip { ioapic: k },
        })
    }

    pub(crate) fn read_pit(
        &self,
    ) -> Result<crate::hw::bhyve::atpit::migrate::AtPitV1> {
        let pit = self.vm_fd.get_pit2()?;
        Ok(devices::pit_from_kvm(&pit))
    }

    pub(crate) fn write_pit(
        &self,
        state: &crate::hw::bhyve::atpit::migrate::AtPitV1,
    ) -> Result<()> {
        let pit = devices::pit_to_kvm(state);
        self.vm_fd.set_pit2(&pit)
    }
}

/// Create an anonymous Linux `memfd` sized to `size` bytes, suitable for dual
/// `mmap` (full R/W segment mapping + guest-protected mapping).
pub(crate) fn create_memfd(name: &str, size: usize) -> Result<File> {
    let cname = std::ffi::CString::new(name)
        .unwrap_or_else(|_| std::ffi::CString::new("propolis-mem").unwrap());
    let fd = unsafe {
        libc::syscall(libc::SYS_memfd_create, cname.as_ptr(), libc::MFD_CLOEXEC)
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd as i32) };
    file.set_len(size as u64)?;
    Ok(file)
}
