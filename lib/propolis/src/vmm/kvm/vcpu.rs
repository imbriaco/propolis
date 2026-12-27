// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux KVM vCPU backend.

use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::Duration;

use bhyve_api::{seg_desc, vm_reg_name, vm_run_state};
use cpuid_utils::{CpuidIdent, CpuidMapConversionError, CpuidSet, CpuidValues};
use kvm_api::{
    kvm_cpuid_entry2, kvm_debugregs, kvm_fpu, kvm_lapic_state, kvm_mp_state,
    kvm_msr_entry, kvm_regs, kvm_segment, kvm_sregs, kvm_vcpu_events, kvm_xcr,
    kvm_xcrs, VcpuFd, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, KVM_EXIT_DEBUG,
    KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_INTERNAL_ERROR, KVM_EXIT_INTR,
    KVM_EXIT_IO, KVM_EXIT_IO_IN, KVM_EXIT_MMIO, KVM_EXIT_SHUTDOWN,
    KVM_EXIT_SYSTEM_EVENT, KVM_EXIT_UNKNOWN, KVM_EXIT_X86_RDMSR,
    KVM_EXIT_X86_WRMSR, KVM_INTERNAL_ERROR_EMULATION,
    KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES, KVM_MP_STATE_HALTED,
    KVM_MP_STATE_INIT_RECEIVED, KVM_MP_STATE_RUNNABLE,
    KVM_MP_STATE_SIPI_RECEIVED, KVM_MP_STATE_UNINITIALIZED,
    KVM_SYSTEM_EVENT_CRASH, KVM_SYSTEM_EVENT_RESET, KVM_SYSTEM_EVENT_SHUTDOWN,
    KVM_VCPUEVENT_VALID_NMI_PENDING, KVM_VCPUEVENT_VALID_SHADOW,
    KVM_VCPUEVENT_VALID_SIPI_VECTOR, KVM_X86_SHADOW_INT_STI,
};
use propolis_types::CpuidVendor;

use crate::common::GuestData;
use crate::exits::{
    InoutReq, InoutRes, InstEmul, IoPort, MmioReadReq, MmioReq, MmioRes,
    MmioWriteReq, Suspend, SuspendDetail, SvmDetail, VmEntry, VmExit,
    VmExitKind,
};
use crate::vcpu::migrate::{
    FpuStateV1, LapicV1, MsrEntry, VcpuCtrlRegsV1, VcpuRunStateV1,
    VcpuSegRegsV1,
};
use crate::vcpu::GetCpuidError;

use super::devices::{host_monotonic_ns, lapic_from_kvm, lapic_to_kvm};
use super::KvmVm;

const MSR_IA32_TSC: u32 = 0x10;
const MSR_IA32_DEBUGCTL: u32 = 0x1d9;
const MSR_EFER: u32 = 0xc000_0080;

extern "C" fn kick_signal_handler(_sig: libc::c_int) {}

fn kick_signal() -> libc::c_int {
    static INIT: Once = Once::new();
    let sig = libc::SIGRTMIN();
    INIT.call_once(|| unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = kick_signal_handler as *const () as usize;
        // Explicitly do NOT set SA_RESTART so KVM_RUN returns EINTR.
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    });
    sig
}

/// Tracks an in-progress multi-element PIO exit (`REP IN`/`REP OUT`).
struct PendingIo {
    direction: u8,
    size: u8,
    port: u16,
    count: u32,
    next_idx: u32,
    data_offset: u64,
    rip: u64,
}

/// Tracks an in-progress `KVM_EXIT_X86_RDMSR` / `KVM_EXIT_X86_WRMSR` exit.
struct PendingMsr {
    is_read: bool,
    rax: u64,
    rdx: u64,
    gp_injected: bool,
}

pub(crate) struct KvmVcpu {
    pub(crate) id: i32,
    pub(crate) fd: VcpuFd,
    initial_sregs: kvm_sregs,
    initial_lapic: kvm_lapic_state,
    activated: AtomicBool,
    kick_pending: AtomicBool,
    nmi_pending: AtomicBool,
    running_tid: AtomicU64,
    pending_io: Mutex<Option<PendingIo>>,
    pending_msr: Mutex<Option<PendingMsr>>,
}

impl KvmVcpu {
    pub(crate) fn create(vm: &KvmVm, id: i32) -> Result<Self> {
        let fd = vm.vm_fd.create_vcpu(id as u32, vm.vcpu_mmap_size)?;

        // Capture KVM's fresh architectural reset state before any mutations
        // so `reboot_state()` can faithfully restore it on VM reset.
        let initial_sregs = fd.get_sregs()?;
        let initial_lapic = fd.get_lapic()?;

        // Ensure the kick signal handler is installed before any vCPU runs.
        let _ = kick_signal();

        Ok(Self {
            id,
            fd,
            initial_sregs,
            initial_lapic,
            activated: AtomicBool::new(false),
            kick_pending: AtomicBool::new(false),
            nmi_pending: AtomicBool::new(false),
            running_tid: AtomicU64::new(0),
            pending_io: Mutex::new(None),
            pending_msr: Mutex::new(None),
        })
    }

    pub(crate) fn activate(&self) -> Result<()> {
        self.activated.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn set_default_capabs(&self) -> Result<()> {
        // With KVM_CREATE_IRQCHIP, KVM natively handles HLT in-kernel without
        // spinning on the host CPU.
        Ok(())
    }

    pub(crate) fn reboot_state(&self) -> Result<()> {
        *self.pending_io.lock().unwrap() = None;
        *self.pending_msr.lock().unwrap() = None;
        self.nmi_pending.store(false, Ordering::SeqCst);

        let regs = kvm_regs {
            rdx: 0x600,
            rip: 0xfff0,
            rflags: 0x2,
            ..Default::default()
        };
        self.fd.set_regs(&regs)?;

        let mut sregs = self.initial_sregs;
        sregs.cs = kvm_segment {
            base: 0xffff_0000,
            limit: 0xffff,
            selector: 0xf000,
            type_: 0xb,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        let data_seg = kvm_segment {
            base: 0,
            limit: 0xffff,
            selector: 0,
            type_: 0x3,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ds = data_seg;
        sregs.es = data_seg;
        sregs.fs = data_seg;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = kvm_segment {
            base: 0,
            limit: 0xffff,
            selector: 0,
            type_: 0xb,
            present: 1,
            dpl: 0,
            db: 0,
            s: 0,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ldt = kvm_segment {
            base: 0,
            limit: 0xffff,
            selector: 0,
            type_: 0x2,
            present: 1,
            dpl: 0,
            db: 0,
            s: 0,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.gdt =
            kvm_api::kvm_dtable { base: 0, limit: 0xffff, padding: [0; 3] };
        sregs.idt =
            kvm_api::kvm_dtable { base: 0, limit: 0xffff, padding: [0; 3] };
        sregs.cr2 = 0;
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.cr8 = 0;
        sregs.efer = 0;
        sregs.apic_base = 0xfee0_0800 | if self.id == 0 { 0x100 } else { 0 };
        sregs.interrupt_bitmap = [0; 4];
        self.fd.set_sregs(&sregs)?;

        self.fd.set_lapic(&self.initial_lapic)?;

        let mp = kvm_mp_state { mp_state: KVM_MP_STATE_UNINITIALIZED };
        self.fd.set_mp_state(&mp)?;

        let events = kvm_vcpu_events {
            flags: KVM_VCPUEVENT_VALID_NMI_PENDING
                | KVM_VCPUEVENT_VALID_SIPI_VECTOR
                | KVM_VCPUEVENT_VALID_SHADOW,
            ..Default::default()
        };
        self.fd.set_vcpu_events(&events)?;

        let dbg = kvm_debugregs {
            dr6: 0xffff_0ff0,
            dr7: 0x0400,
            ..Default::default()
        };
        self.fd.set_debugregs(&dbg)?;

        self.fd.set_fpu(&kvm_fpu::default())?;

        Ok(())
    }

    pub(crate) fn barrier(&self) -> Result<()> {
        self.kick_pending.store(true, Ordering::SeqCst);
        self.fd.set_immediate_exit(1);
        let tid = self.running_tid.load(Ordering::SeqCst);
        if tid != 0 {
            let sig = kick_signal();
            unsafe {
                libc::pthread_kill(tid as libc::pthread_t, sig);
            }
        }
        Ok(())
    }

    pub(crate) fn run(
        &self,
        vm: &KvmVm,
        entry: &VmEntry,
        exit_when_consistent: bool,
    ) -> Result<VmExit> {
        if let Some(detail) = vm.suspend_detail() {
            return Ok(VmExit {
                rip: self.current_rip(),
                inst_len: 0,
                kind: VmExitKind::Suspended(detail),
            });
        }

        // Complete any pending exit fulfillment from the previous VM exit.
        match entry {
            VmEntry::InoutFulfill(res) => {
                let mut guard = self.pending_io.lock().unwrap();
                if let Some(ref mut pio) = *guard {
                    if let InoutRes::In(port, val) = res {
                        self.write_io_data(
                            pio.data_offset,
                            pio.next_idx,
                            port.bytes,
                            *val,
                        );
                    }
                    pio.next_idx += 1;
                    if pio.next_idx < pio.count {
                        // More elements remain in this REP IN/OUT string op.
                        let req = self.build_io_req(pio);
                        let rip = pio.rip;
                        return Ok(VmExit {
                            rip,
                            inst_len: 0,
                            kind: VmExitKind::Inout(req),
                        });
                    }
                }
                *guard = None;
            }
            VmEntry::MmioFulfill(MmioRes::Read(read)) => {
                let run = unsafe { &mut *self.fd.kvm_run_ptr() };
                let n = usize::from(read.bytes).min(8);
                let bytes = read.data.to_le_bytes();
                unsafe {
                    run.u.mmio.data[..n].copy_from_slice(&bytes[..n]);
                }
            }
            VmEntry::MmioFulfill(MmioRes::Write(_)) => {}
            VmEntry::Run => {
                if let Some(msr) = self.pending_msr.lock().unwrap().take() {
                    let run = unsafe { &mut *self.fd.kvm_run_ptr() };
                    if msr.gp_injected {
                        run.u.msr.error = 1;
                    } else if msr.is_read {
                        run.u.msr.error = 0;
                        run.u.msr.data =
                            (msr.rdx << 32) | (msr.rax & 0xffff_ffff);
                    } else {
                        run.u.msr.error = 0;
                    }
                }
            }
        }

        // Record our thread ID before checking pending NMI/kick flags so a
        // concurrent inject_nmi() or barrier() either sets the flag before we
        // read it or observes our non-zero tid and wakes us with kick_signal().
        let self_tid = unsafe { libc::pthread_self() as u64 };
        self.running_tid.store(self_tid, Ordering::SeqCst);

        if self.nmi_pending.swap(false, Ordering::SeqCst) {
            self.fd.nmi()?;
        }

        let kicked = self.kick_pending.swap(false, Ordering::SeqCst);
        if kicked || exit_when_consistent {
            self.fd.set_immediate_exit(1);
        }

        let res = self.fd.run();

        self.running_tid.store(0, Ordering::SeqCst);
        if !self.kick_pending.load(Ordering::SeqCst) {
            self.fd.set_immediate_exit(0);
        }

        match res {
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINTR) | Some(libc::EAGAIN)
                ) =>
            {
                if let Some(detail) = vm.suspend_detail() {
                    return Ok(VmExit {
                        rip: self.current_rip(),
                        inst_len: 0,
                        kind: VmExitKind::Suspended(detail),
                    });
                }
                return Ok(VmExit {
                    rip: self.current_rip(),
                    inst_len: 0,
                    kind: VmExitKind::Bogus,
                });
            }
            Err(e) => return Err(e),
            Ok(()) => {}
        }

        self.parse_kvm_exit(vm)
    }

    fn current_rip(&self) -> u64 {
        self.fd.get_regs().map(|r| r.rip).unwrap_or(0)
    }

    fn read_io_data(&self, data_offset: u64, idx: u32, size: u8) -> u32 {
        let off = data_offset as usize + (idx as usize) * usize::from(size);
        let len = usize::from(size).min(4);
        assert!(off + len <= self.fd.mmap_len(), "kvm_run IO offset OOB");
        let base = self.fd.kvm_run_ptr() as *const u8;
        let mut buf = [0u8; 4];
        unsafe {
            std::ptr::copy_nonoverlapping(base.add(off), buf.as_mut_ptr(), len);
        }
        u32::from_le_bytes(buf)
    }

    fn write_io_data(&self, data_offset: u64, idx: u32, size: u8, val: u32) {
        let off = data_offset as usize + (idx as usize) * usize::from(size);
        let len = usize::from(size).min(4);
        assert!(off + len <= self.fd.mmap_len(), "kvm_run IO offset OOB");
        let base = self.fd.kvm_run_ptr() as *mut u8;
        let bytes = val.to_le_bytes();
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(off), len);
        }
    }

    fn build_io_req(&self, pio: &PendingIo) -> InoutReq {
        let port = IoPort { port: pio.port, bytes: pio.size };
        if pio.direction == KVM_EXIT_IO_IN {
            InoutReq::In(port)
        } else {
            let val =
                self.read_io_data(pio.data_offset, pio.next_idx, pio.size);
            InoutReq::Out(port, val)
        }
    }

    fn parse_kvm_exit(&self, vm: &KvmVm) -> Result<VmExit> {
        let run = unsafe { &*self.fd.kvm_run_ptr() };
        let reason = run.exit_reason;
        let rip = self.current_rip();

        let kind = match reason {
            KVM_EXIT_IO => {
                let io = unsafe { run.u.io };
                let pio = PendingIo {
                    direction: io.direction,
                    size: io.size,
                    port: io.port,
                    count: io.count.max(1),
                    next_idx: 0,
                    data_offset: io.data_offset,
                    rip,
                };
                let req = self.build_io_req(&pio);
                *self.pending_io.lock().unwrap() = Some(pio);
                VmExitKind::Inout(req)
            }
            KVM_EXIT_MMIO => {
                let mmio = unsafe { run.u.mmio };
                let bytes = mmio.len as u8;
                if mmio.is_write == 0 {
                    VmExitKind::Mmio(MmioReq::Read(MmioReadReq {
                        addr: mmio.phys_addr,
                        bytes,
                    }))
                } else {
                    let data = u64::from_le_bytes(mmio.data);
                    let mask = match bytes {
                        1 => 0xff,
                        2 => 0xffff,
                        4 => 0xffff_ffff,
                        _ => u64::MAX,
                    };
                    VmExitKind::Mmio(MmioReq::Write(MmioWriteReq {
                        addr: mmio.phys_addr,
                        data: data & mask,
                        bytes,
                    }))
                }
            }
            KVM_EXIT_X86_RDMSR => {
                let msr = unsafe { run.u.msr };
                *self.pending_msr.lock().unwrap() = Some(PendingMsr {
                    is_read: true,
                    rax: 0,
                    rdx: 0,
                    gp_injected: false,
                });
                VmExitKind::Rdmsr(msr.index)
            }
            KVM_EXIT_X86_WRMSR => {
                let msr = unsafe { run.u.msr };
                *self.pending_msr.lock().unwrap() = Some(PendingMsr {
                    is_read: false,
                    rax: 0,
                    rdx: 0,
                    gp_injected: false,
                });
                VmExitKind::Wrmsr(msr.index, msr.data)
            }
            KVM_EXIT_SHUTDOWN => {
                let when =
                    Duration::from_nanos(host_monotonic_ns().max(0) as u64);
                VmExitKind::Suspended(SuspendDetail {
                    kind: Suspend::TripleFault(self.id),
                    when,
                })
            }
            KVM_EXIT_SYSTEM_EVENT => {
                let ev = unsafe { run.u.system_event };
                let when =
                    Duration::from_nanos(host_monotonic_ns().max(0) as u64);
                let kind = match ev.type_ {
                    KVM_SYSTEM_EVENT_SHUTDOWN => Suspend::Halt,
                    KVM_SYSTEM_EVENT_RESET => Suspend::Reset,
                    KVM_SYSTEM_EVENT_CRASH => Suspend::TripleFault(self.id),
                    _ => Suspend::Halt,
                };
                VmExitKind::Suspended(SuspendDetail { kind, when })
            }
            KVM_EXIT_INTR | KVM_EXIT_HLT => {
                if let Some(detail) = vm.suspend_detail() {
                    VmExitKind::Suspended(detail)
                } else {
                    VmExitKind::Bogus
                }
            }
            KVM_EXIT_DEBUG => VmExitKind::Debug,
            KVM_EXIT_INTERNAL_ERROR => {
                let internal = unsafe { run.u.internal };
                if internal.suberror == KVM_INTERNAL_ERROR_EMULATION {
                    let ef = unsafe { run.u.emulation_failure };
                    let mut inst_data = [0u8; 15];
                    let len = if ef.flags
                        & KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES
                        != 0
                    {
                        let n = ef.insn_size.min(15);
                        inst_data[..usize::from(n)]
                            .copy_from_slice(&ef.insn_bytes[..usize::from(n)]);
                        n
                    } else {
                        0
                    };
                    VmExitKind::InstEmul(InstEmul {
                        inst_data: GuestData::from(inst_data),
                        len,
                    })
                } else {
                    VmExitKind::Unknown(internal.suberror as i32)
                }
            }
            KVM_EXIT_FAIL_ENTRY => {
                let fail = unsafe { run.u.fail_entry };
                VmExitKind::SvmError(SvmDetail {
                    exit_code: fail.hardware_entry_failure_reason,
                    info1: u64::from(fail.cpu),
                    info2: 0,
                })
            }
            KVM_EXIT_UNKNOWN => {
                let hw = unsafe { run.u.hw };
                VmExitKind::Unknown(hw.hardware_exit_reason as i32)
            }
            other => VmExitKind::Unknown(other as i32),
        };

        Ok(VmExit { rip, inst_len: 0, kind })
    }

    pub(crate) fn set_reg(&self, reg: vm_reg_name, val: u64) -> Result<()> {
        // If we are in the middle of servicing a KVM_EXIT_X86_RDMSR exit,
        // Propolis writes RAX and RDX to return the MSR value. Capture those
        // values so we can populate `kvm_run.u.msr.data` on re-entry.
        if matches!(
            reg,
            vm_reg_name::VM_REG_GUEST_RAX | vm_reg_name::VM_REG_GUEST_RDX
        ) {
            if let Some(ref mut msr) = *self.pending_msr.lock().unwrap() {
                if msr.is_read {
                    match reg {
                        vm_reg_name::VM_REG_GUEST_RAX => msr.rax = val,
                        vm_reg_name::VM_REG_GUEST_RDX => msr.rdx = val,
                        _ => unreachable!(),
                    }
                    return Ok(());
                }
            }
        }

        match reg {
            vm_reg_name::VM_REG_GUEST_RAX
            | vm_reg_name::VM_REG_GUEST_RBX
            | vm_reg_name::VM_REG_GUEST_RCX
            | vm_reg_name::VM_REG_GUEST_RDX
            | vm_reg_name::VM_REG_GUEST_RSI
            | vm_reg_name::VM_REG_GUEST_RDI
            | vm_reg_name::VM_REG_GUEST_RBP
            | vm_reg_name::VM_REG_GUEST_RSP
            | vm_reg_name::VM_REG_GUEST_R8
            | vm_reg_name::VM_REG_GUEST_R9
            | vm_reg_name::VM_REG_GUEST_R10
            | vm_reg_name::VM_REG_GUEST_R11
            | vm_reg_name::VM_REG_GUEST_R12
            | vm_reg_name::VM_REG_GUEST_R13
            | vm_reg_name::VM_REG_GUEST_R14
            | vm_reg_name::VM_REG_GUEST_R15
            | vm_reg_name::VM_REG_GUEST_RIP
            | vm_reg_name::VM_REG_GUEST_RFLAGS => {
                let mut regs = self.fd.get_regs()?;
                match reg {
                    vm_reg_name::VM_REG_GUEST_RAX => regs.rax = val,
                    vm_reg_name::VM_REG_GUEST_RBX => regs.rbx = val,
                    vm_reg_name::VM_REG_GUEST_RCX => regs.rcx = val,
                    vm_reg_name::VM_REG_GUEST_RDX => regs.rdx = val,
                    vm_reg_name::VM_REG_GUEST_RSI => regs.rsi = val,
                    vm_reg_name::VM_REG_GUEST_RDI => regs.rdi = val,
                    vm_reg_name::VM_REG_GUEST_RBP => regs.rbp = val,
                    vm_reg_name::VM_REG_GUEST_RSP => regs.rsp = val,
                    vm_reg_name::VM_REG_GUEST_R8 => regs.r8 = val,
                    vm_reg_name::VM_REG_GUEST_R9 => regs.r9 = val,
                    vm_reg_name::VM_REG_GUEST_R10 => regs.r10 = val,
                    vm_reg_name::VM_REG_GUEST_R11 => regs.r11 = val,
                    vm_reg_name::VM_REG_GUEST_R12 => regs.r12 = val,
                    vm_reg_name::VM_REG_GUEST_R13 => regs.r13 = val,
                    vm_reg_name::VM_REG_GUEST_R14 => regs.r14 = val,
                    vm_reg_name::VM_REG_GUEST_R15 => regs.r15 = val,
                    vm_reg_name::VM_REG_GUEST_RIP => regs.rip = val,
                    vm_reg_name::VM_REG_GUEST_RFLAGS => regs.rflags = val,
                    _ => unreachable!(),
                }
                self.fd.set_regs(&regs)
            }
            vm_reg_name::VM_REG_GUEST_CR0
            | vm_reg_name::VM_REG_GUEST_CR2
            | vm_reg_name::VM_REG_GUEST_CR3
            | vm_reg_name::VM_REG_GUEST_CR4
            | vm_reg_name::VM_REG_GUEST_EFER
            | vm_reg_name::VM_REG_GUEST_CS
            | vm_reg_name::VM_REG_GUEST_DS
            | vm_reg_name::VM_REG_GUEST_ES
            | vm_reg_name::VM_REG_GUEST_FS
            | vm_reg_name::VM_REG_GUEST_GS
            | vm_reg_name::VM_REG_GUEST_SS
            | vm_reg_name::VM_REG_GUEST_TR
            | vm_reg_name::VM_REG_GUEST_LDTR => {
                let mut sregs = self.fd.get_sregs()?;
                match reg {
                    vm_reg_name::VM_REG_GUEST_CR0 => {
                        sregs.cr0 = val;
                        // Match x86 hardware: enabling CR0.PG while EFER.LME
                        // is set activates long mode (EFER.LMA = 1); clearing
                        // CR0.PG clears EFER.LMA.
                        const CR0_PG: u64 = 1 << 31;
                        const EFER_LME: u64 = 1 << 8;
                        const EFER_LMA: u64 = 1 << 10;
                        if sregs.cr0 & CR0_PG != 0 && sregs.efer & EFER_LME != 0
                        {
                            sregs.efer |= EFER_LMA;
                        } else if sregs.cr0 & CR0_PG == 0 {
                            sregs.efer &= !EFER_LMA;
                        }
                    }
                    vm_reg_name::VM_REG_GUEST_CR2 => sregs.cr2 = val,
                    vm_reg_name::VM_REG_GUEST_CR3 => sregs.cr3 = val,
                    vm_reg_name::VM_REG_GUEST_CR4 => sregs.cr4 = val,
                    vm_reg_name::VM_REG_GUEST_EFER => sregs.efer = val,
                    vm_reg_name::VM_REG_GUEST_CS => {
                        sregs.cs.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_DS => {
                        sregs.ds.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_ES => {
                        sregs.es.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_FS => {
                        sregs.fs.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_GS => {
                        sregs.gs.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_SS => {
                        sregs.ss.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_TR => {
                        sregs.tr.selector = val as u16
                    }
                    vm_reg_name::VM_REG_GUEST_LDTR => {
                        sregs.ldt.selector = val as u16
                    }
                    _ => unreachable!(),
                }
                self.fd.set_sregs(&sregs)
            }
            vm_reg_name::VM_REG_GUEST_DR0
            | vm_reg_name::VM_REG_GUEST_DR1
            | vm_reg_name::VM_REG_GUEST_DR2
            | vm_reg_name::VM_REG_GUEST_DR3
            | vm_reg_name::VM_REG_GUEST_DR6
            | vm_reg_name::VM_REG_GUEST_DR7 => {
                let mut dbg = self.fd.get_debugregs()?;
                match reg {
                    vm_reg_name::VM_REG_GUEST_DR0 => dbg.db[0] = val,
                    vm_reg_name::VM_REG_GUEST_DR1 => dbg.db[1] = val,
                    vm_reg_name::VM_REG_GUEST_DR2 => dbg.db[2] = val,
                    vm_reg_name::VM_REG_GUEST_DR3 => dbg.db[3] = val,
                    vm_reg_name::VM_REG_GUEST_DR6 => dbg.dr6 = val,
                    vm_reg_name::VM_REG_GUEST_DR7 => dbg.dr7 = val,
                    _ => unreachable!(),
                }
                self.fd.set_debugregs(&dbg)
            }
            vm_reg_name::VM_REG_GUEST_XCR0 => {
                let mut xcrs = kvm_xcrs { nr_xcrs: 1, ..Default::default() };
                xcrs.xcrs[0] = kvm_xcr { xcr: 0, reserved: 0, value: val };
                self.fd.set_xcrs(&xcrs)
            }
            vm_reg_name::VM_REG_GUEST_INTR_SHADOW => {
                let mut events = self.fd.get_vcpu_events()?;
                events.interrupt.shadow =
                    if val != 0 { KVM_X86_SHADOW_INT_STI } else { 0 };
                events.flags |= KVM_VCPUEVENT_VALID_SHADOW;
                self.fd.set_vcpu_events(&events)
            }
            _ => Err(Error::new(
                ErrorKind::Unsupported,
                format!("unsupported KVM set_reg {:?}", reg),
            )),
        }
    }

    pub(crate) fn get_reg(&self, reg: vm_reg_name) -> Result<u64> {
        match reg {
            vm_reg_name::VM_REG_GUEST_RAX
            | vm_reg_name::VM_REG_GUEST_RBX
            | vm_reg_name::VM_REG_GUEST_RCX
            | vm_reg_name::VM_REG_GUEST_RDX
            | vm_reg_name::VM_REG_GUEST_RSI
            | vm_reg_name::VM_REG_GUEST_RDI
            | vm_reg_name::VM_REG_GUEST_RBP
            | vm_reg_name::VM_REG_GUEST_RSP
            | vm_reg_name::VM_REG_GUEST_R8
            | vm_reg_name::VM_REG_GUEST_R9
            | vm_reg_name::VM_REG_GUEST_R10
            | vm_reg_name::VM_REG_GUEST_R11
            | vm_reg_name::VM_REG_GUEST_R12
            | vm_reg_name::VM_REG_GUEST_R13
            | vm_reg_name::VM_REG_GUEST_R14
            | vm_reg_name::VM_REG_GUEST_R15
            | vm_reg_name::VM_REG_GUEST_RIP
            | vm_reg_name::VM_REG_GUEST_RFLAGS => {
                let regs = self.fd.get_regs()?;
                Ok(match reg {
                    vm_reg_name::VM_REG_GUEST_RAX => regs.rax,
                    vm_reg_name::VM_REG_GUEST_RBX => regs.rbx,
                    vm_reg_name::VM_REG_GUEST_RCX => regs.rcx,
                    vm_reg_name::VM_REG_GUEST_RDX => regs.rdx,
                    vm_reg_name::VM_REG_GUEST_RSI => regs.rsi,
                    vm_reg_name::VM_REG_GUEST_RDI => regs.rdi,
                    vm_reg_name::VM_REG_GUEST_RBP => regs.rbp,
                    vm_reg_name::VM_REG_GUEST_RSP => regs.rsp,
                    vm_reg_name::VM_REG_GUEST_R8 => regs.r8,
                    vm_reg_name::VM_REG_GUEST_R9 => regs.r9,
                    vm_reg_name::VM_REG_GUEST_R10 => regs.r10,
                    vm_reg_name::VM_REG_GUEST_R11 => regs.r11,
                    vm_reg_name::VM_REG_GUEST_R12 => regs.r12,
                    vm_reg_name::VM_REG_GUEST_R13 => regs.r13,
                    vm_reg_name::VM_REG_GUEST_R14 => regs.r14,
                    vm_reg_name::VM_REG_GUEST_R15 => regs.r15,
                    vm_reg_name::VM_REG_GUEST_RIP => regs.rip,
                    vm_reg_name::VM_REG_GUEST_RFLAGS => regs.rflags,
                    _ => unreachable!(),
                })
            }
            vm_reg_name::VM_REG_GUEST_CR0
            | vm_reg_name::VM_REG_GUEST_CR2
            | vm_reg_name::VM_REG_GUEST_CR3
            | vm_reg_name::VM_REG_GUEST_CR4
            | vm_reg_name::VM_REG_GUEST_EFER
            | vm_reg_name::VM_REG_GUEST_CS
            | vm_reg_name::VM_REG_GUEST_DS
            | vm_reg_name::VM_REG_GUEST_ES
            | vm_reg_name::VM_REG_GUEST_FS
            | vm_reg_name::VM_REG_GUEST_GS
            | vm_reg_name::VM_REG_GUEST_SS
            | vm_reg_name::VM_REG_GUEST_TR
            | vm_reg_name::VM_REG_GUEST_LDTR => {
                let sregs = self.fd.get_sregs()?;
                Ok(match reg {
                    vm_reg_name::VM_REG_GUEST_CR0 => sregs.cr0,
                    vm_reg_name::VM_REG_GUEST_CR2 => sregs.cr2,
                    vm_reg_name::VM_REG_GUEST_CR3 => sregs.cr3,
                    vm_reg_name::VM_REG_GUEST_CR4 => sregs.cr4,
                    vm_reg_name::VM_REG_GUEST_EFER => sregs.efer,
                    vm_reg_name::VM_REG_GUEST_CS => {
                        u64::from(sregs.cs.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_DS => {
                        u64::from(sregs.ds.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_ES => {
                        u64::from(sregs.es.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_FS => {
                        u64::from(sregs.fs.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_GS => {
                        u64::from(sregs.gs.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_SS => {
                        u64::from(sregs.ss.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_TR => {
                        u64::from(sregs.tr.selector)
                    }
                    vm_reg_name::VM_REG_GUEST_LDTR => {
                        u64::from(sregs.ldt.selector)
                    }
                    _ => unreachable!(),
                })
            }
            vm_reg_name::VM_REG_GUEST_DR0
            | vm_reg_name::VM_REG_GUEST_DR1
            | vm_reg_name::VM_REG_GUEST_DR2
            | vm_reg_name::VM_REG_GUEST_DR3
            | vm_reg_name::VM_REG_GUEST_DR6
            | vm_reg_name::VM_REG_GUEST_DR7 => {
                let dbg = self.fd.get_debugregs()?;
                Ok(match reg {
                    vm_reg_name::VM_REG_GUEST_DR0 => dbg.db[0],
                    vm_reg_name::VM_REG_GUEST_DR1 => dbg.db[1],
                    vm_reg_name::VM_REG_GUEST_DR2 => dbg.db[2],
                    vm_reg_name::VM_REG_GUEST_DR3 => dbg.db[3],
                    vm_reg_name::VM_REG_GUEST_DR6 => dbg.dr6,
                    vm_reg_name::VM_REG_GUEST_DR7 => dbg.dr7,
                    _ => unreachable!(),
                })
            }
            vm_reg_name::VM_REG_GUEST_XCR0 => {
                let xcrs = self.fd.get_xcrs()?;
                let val = xcrs
                    .xcrs
                    .iter()
                    .take(xcrs.nr_xcrs as usize)
                    .find(|x| x.xcr == 0)
                    .map(|x| x.value)
                    .unwrap_or(1);
                Ok(val)
            }
            vm_reg_name::VM_REG_GUEST_INTR_SHADOW => {
                let events = self.fd.get_vcpu_events()?;
                Ok(u64::from(events.interrupt.shadow != 0))
            }
            _ => Err(Error::new(
                ErrorKind::Unsupported,
                format!("unsupported KVM get_reg {:?}", reg),
            )),
        }
    }

    pub(crate) fn set_segreg(
        &self,
        reg: vm_reg_name,
        seg: &seg_desc,
    ) -> Result<()> {
        let mut sregs = self.fd.get_sregs()?;
        match reg {
            vm_reg_name::VM_REG_GUEST_CS => apply_seg_desc(&mut sregs.cs, seg),
            vm_reg_name::VM_REG_GUEST_DS => apply_seg_desc(&mut sregs.ds, seg),
            vm_reg_name::VM_REG_GUEST_ES => apply_seg_desc(&mut sregs.es, seg),
            vm_reg_name::VM_REG_GUEST_FS => apply_seg_desc(&mut sregs.fs, seg),
            vm_reg_name::VM_REG_GUEST_GS => apply_seg_desc(&mut sregs.gs, seg),
            vm_reg_name::VM_REG_GUEST_SS => apply_seg_desc(&mut sregs.ss, seg),
            vm_reg_name::VM_REG_GUEST_TR => apply_seg_desc(&mut sregs.tr, seg),
            vm_reg_name::VM_REG_GUEST_LDTR => {
                apply_seg_desc(&mut sregs.ldt, seg)
            }
            vm_reg_name::VM_REG_GUEST_GDTR => {
                sregs.gdt.base = seg.base;
                sregs.gdt.limit = seg.limit as u16;
            }
            vm_reg_name::VM_REG_GUEST_IDTR => {
                sregs.idt.base = seg.base;
                sregs.idt.limit = seg.limit as u16;
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("not a segment register: {:?}", reg),
                ))
            }
        }
        self.fd.set_sregs(&sregs)
    }

    pub(crate) fn get_segreg(&self, reg: vm_reg_name) -> Result<seg_desc> {
        let sregs = self.fd.get_sregs()?;
        Ok(match reg {
            vm_reg_name::VM_REG_GUEST_CS => seg_from_kvm(&sregs.cs),
            vm_reg_name::VM_REG_GUEST_DS => seg_from_kvm(&sregs.ds),
            vm_reg_name::VM_REG_GUEST_ES => seg_from_kvm(&sregs.es),
            vm_reg_name::VM_REG_GUEST_FS => seg_from_kvm(&sregs.fs),
            vm_reg_name::VM_REG_GUEST_GS => seg_from_kvm(&sregs.gs),
            vm_reg_name::VM_REG_GUEST_SS => seg_from_kvm(&sregs.ss),
            vm_reg_name::VM_REG_GUEST_TR => seg_from_kvm(&sregs.tr),
            vm_reg_name::VM_REG_GUEST_LDTR => seg_from_kvm(&sregs.ldt),
            vm_reg_name::VM_REG_GUEST_GDTR => seg_desc {
                base: sregs.gdt.base,
                limit: u32::from(sregs.gdt.limit),
                access: 0,
            },
            vm_reg_name::VM_REG_GUEST_IDTR => seg_desc {
                base: sregs.idt.base,
                limit: u32::from(sregs.idt.limit),
                access: 0,
            },
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("not a segment register: {:?}", reg),
                ))
            }
        })
    }

    pub(crate) fn set_cpuid(&self, vm: &KvmVm, values: CpuidSet) -> Result<()> {
        let entries: Vec<kvm_cpuid_entry2> = if values.is_empty() {
            let mut supported = vm.kvm_fd.get_supported_cpuid()?;
            let id = self.id as u32;
            for ent in &mut supported {
                match ent.function {
                    0x1 => {
                        ent.ebx = (ent.ebx & 0x00ff_ffff) | ((id & 0xff) << 24);
                    }
                    0xb | 0x1f => {
                        ent.edx = id;
                    }
                    0x8000_001e => {
                        ent.eax = id;
                    }
                    _ => {}
                }
            }
            supported
        } else {
            values
                .iter()
                .map(|(ident, vals)| {
                    let is_indexed = ident.subleaf.is_some()
                        || leaf_uses_subleaf(ident.leaf);
                    kvm_cpuid_entry2 {
                        function: ident.leaf,
                        index: ident.subleaf.unwrap_or(0),
                        flags: if is_indexed {
                            KVM_CPUID_FLAG_SIGNIFCANT_INDEX
                        } else {
                            0
                        },
                        eax: vals.eax,
                        ebx: vals.ebx,
                        ecx: vals.ecx,
                        edx: vals.edx,
                        padding: [0; 3],
                    }
                })
                .collect()
        };

        self.fd.set_cpuid2(&entries)
    }

    pub(crate) fn get_cpuid(
        &self,
    ) -> std::result::Result<CpuidSet, GetCpuidError> {
        let entries =
            self.fd.get_cpuid2().map_err(GetCpuidError::ReadIoctlFailed)?;

        let vendor = entries
            .iter()
            .find(|e| e.function == 0)
            .map(|e| CpuidValues {
                eax: e.eax,
                ebx: e.ebx,
                ecx: e.ecx,
                edx: e.edx,
            })
            .map(CpuidVendor::try_from)
            .transpose()
            .map_err(GetCpuidError::UnsupportedVendor)?
            .unwrap_or_else(|| {
                CpuidVendor::try_from(cpuid_utils::host::query(
                    CpuidIdent::leaf(0),
                ))
                .unwrap_or(CpuidVendor::Amd)
            });

        let mut set = CpuidSet::new(vendor);
        for ent in entries {
            let ident = if ent.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0 {
                CpuidIdent::subleaf(ent.function, ent.index)
            } else {
                CpuidIdent::leaf(ent.function)
            };
            let vals = CpuidValues {
                eax: ent.eax,
                ebx: ent.ebx,
                ecx: ent.ecx,
                edx: ent.edx,
            };
            let _ = set
                .insert(ident, vals)
                .map_err(CpuidMapConversionError::SubleafConflict)?;
        }
        Ok(set)
    }

    pub(crate) fn set_run_state(
        &self,
        state: u32,
        sipi_vector: Option<u8>,
    ) -> Result<()> {
        let mp_state = if state & bhyve_api::VRS_PEND_SIPI != 0 {
            KVM_MP_STATE_SIPI_RECEIVED
        } else if state & bhyve_api::VRS_RUN != 0 {
            KVM_MP_STATE_RUNNABLE
        } else if state & bhyve_api::VRS_INIT != 0 {
            KVM_MP_STATE_UNINITIALIZED
        } else {
            KVM_MP_STATE_HALTED
        };
        if let Some(vec) = sipi_vector {
            if state & bhyve_api::VRS_PEND_SIPI != 0 {
                let mut events = self.fd.get_vcpu_events()?;
                events.sipi_vector = u32::from(vec);
                events.flags |= KVM_VCPUEVENT_VALID_SIPI_VECTOR;
                self.fd.set_vcpu_events(&events)?;
            }
        }
        self.fd.set_mp_state(&kvm_mp_state { mp_state })
    }

    pub(crate) fn get_run_state(&self) -> Result<vm_run_state> {
        let mp = self.fd.get_mp_state()?;
        let events = self.fd.get_vcpu_events()?;
        let state = match mp.mp_state {
            KVM_MP_STATE_RUNNABLE => bhyve_api::VRS_RUN,
            KVM_MP_STATE_HALTED => bhyve_api::VRS_HALT,
            KVM_MP_STATE_UNINITIALIZED | KVM_MP_STATE_INIT_RECEIVED => {
                bhyve_api::VRS_INIT
            }
            KVM_MP_STATE_SIPI_RECEIVED => {
                bhyve_api::VRS_INIT | bhyve_api::VRS_PEND_SIPI
            }
            _ => bhyve_api::VRS_RUN,
        };
        Ok(vm_run_state {
            vcpuid: self.id,
            state,
            sipi_vector: events.sipi_vector as u8,
            ..Default::default()
        })
    }

    pub(crate) fn inject_nmi(&self) -> Result<()> {
        // Defer KVM_NMI to the vCPU's own thread: KVM_NMI acquires vcpu->mutex
        // in the kernel, which is held continuously while KVM_RUN is active
        // (e.g. parked in HLT), so invoking it from another thread deadlocks.
        self.nmi_pending.store(true, Ordering::SeqCst);
        let tid = self.running_tid.load(Ordering::SeqCst);
        if tid != 0 {
            self.fd.set_immediate_exit(1);
            let sig = kick_signal();
            unsafe {
                libc::pthread_kill(tid as libc::pthread_t, sig);
            }
        }
        Ok(())
    }

    pub(crate) fn inject_gp(&self) -> Result<()> {
        if let Some(ref mut msr) = *self.pending_msr.lock().unwrap() {
            msr.gp_injected = true;
            return Ok(());
        }
        let mut events = self.fd.get_vcpu_events()?;
        events.exception.injected = 1;
        events.exception.nr = 13; // #GP
        events.exception.has_error_code = 1;
        events.exception.error_code = 0;
        self.fd.set_vcpu_events(&events)
    }

    pub(crate) fn read_tsc(&self) -> Result<u64> {
        let mut entry =
            [kvm_msr_entry { index: MSR_IA32_TSC, reserved: 0, data: 0 }];
        self.fd.get_msrs(&mut entry)?;
        Ok(entry[0].data)
    }

    pub(crate) fn write_tsc(&self, tsc: u64) -> Result<()> {
        let entry =
            [kvm_msr_entry { index: MSR_IA32_TSC, reserved: 0, data: tsc }];
        self.fd.set_msrs(&entry)?;
        Ok(())
    }

    pub(crate) fn read_run_state_v1(&self) -> Result<VcpuRunStateV1> {
        let run_state = self.get_run_state()?;
        let events = self.fd.get_vcpu_events()?;
        let pending_exception = if events.exception.injected != 0
            || events.exception.pending != 0
        {
            u64::from(events.exception.nr)
                | (u64::from(events.exception.error_code) << 32)
                | (1u64 << 31)
        } else {
            0
        };
        Ok(VcpuRunStateV1 {
            run_state: run_state.state,
            sipi_vector: run_state.sipi_vector,
            intr_shadow: events.interrupt.shadow != 0,
            pending_nmi: events.nmi.pending != 0 || events.nmi.injected != 0,
            pending_extint: events.interrupt.injected != 0,
            pending_exception,
            pending_intinfo: if events.interrupt.injected != 0 {
                u64::from(events.interrupt.nr) | (1u64 << 31)
            } else {
                0
            },
        })
    }

    pub(crate) fn write_run_state_v1(&self, st: VcpuRunStateV1) -> Result<()> {
        self.set_run_state(st.run_state, Some(st.sipi_vector))?;
        let mut events = self.fd.get_vcpu_events()?;
        events.interrupt.shadow =
            if st.intr_shadow { KVM_X86_SHADOW_INT_STI } else { 0 };
        events.nmi.pending = u8::from(st.pending_nmi);
        events.sipi_vector = u32::from(st.sipi_vector);
        if st.pending_intinfo & (1 << 31) != 0 {
            events.interrupt.injected = 1;
            events.interrupt.nr = (st.pending_intinfo & 0xff) as u8;
        }
        if st.pending_exception & (1 << 31) != 0 {
            events.exception.injected = 1;
            events.exception.nr = (st.pending_exception & 0xff) as u8;
            events.exception.error_code = (st.pending_exception >> 32) as u32;
        }
        events.flags |= KVM_VCPUEVENT_VALID_NMI_PENDING
            | KVM_VCPUEVENT_VALID_SIPI_VECTOR
            | KVM_VCPUEVENT_VALID_SHADOW;
        self.fd.set_vcpu_events(&events)
    }

    pub(crate) fn read_msrs_v1(&self, vm: &KvmVm) -> Result<Vec<MsrEntry>> {
        let indices = vm.kvm_fd.get_msr_index_list().unwrap_or_default();
        let mut out = Vec::new();
        for idx in indices {
            if idx == MSR_EFER || idx == MSR_IA32_DEBUGCTL {
                continue;
            }
            let mut ent = [kvm_msr_entry { index: idx, reserved: 0, data: 0 }];
            if let Ok(1) = self.fd.get_msrs(&mut ent) {
                out.push(MsrEntry { ident: idx, value: ent[0].data });
            }
        }
        out.sort_unstable_by_key(|v| v.ident);
        Ok(out)
    }

    pub(crate) fn write_msrs_v1(&self, entries: &[MsrEntry]) -> Result<()> {
        for e in entries {
            if e.ident == MSR_EFER || e.ident == MSR_IA32_DEBUGCTL {
                continue;
            }
            let ent =
                [kvm_msr_entry { index: e.ident, reserved: 0, data: e.value }];
            // Best-effort per-MSR write: some host-exposed MSRs in the KVM
            // index list are read-only or conditional on CPUID features.
            let _ = self.fd.set_msrs(&ent);
        }
        Ok(())
    }

    pub(crate) fn read_fpu_v1(&self) -> Result<FpuStateV1> {
        let xsave = self.fd.get_xsave()?;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                xsave.region.as_ptr() as *const u8,
                std::mem::size_of::<kvm_api::kvm_xsave>(),
            )
        };
        Ok(FpuStateV1 { blob: bytes.to_vec() })
    }

    pub(crate) fn write_fpu_v1(&self, state: FpuStateV1) -> Result<()> {
        let mut xsave = kvm_api::kvm_xsave::default();
        let dst = unsafe {
            std::slice::from_raw_parts_mut(
                xsave.region.as_mut_ptr() as *mut u8,
                std::mem::size_of::<kvm_api::kvm_xsave>(),
            )
        };
        let n = state.blob.len().min(dst.len());
        dst[..n].copy_from_slice(&state.blob[..n]);
        self.fd.set_xsave(&xsave)
    }

    pub(crate) fn read_lapic_v1(&self) -> Result<LapicV1> {
        let lapic = self.fd.get_lapic()?;
        let sregs = self.fd.get_sregs()?;
        Ok(lapic_from_kvm(&lapic, sregs.apic_base))
    }

    pub(crate) fn write_lapic_v1(&self, state: LapicV1) -> Result<()> {
        let mut sregs = self.fd.get_sregs()?;
        sregs.apic_base = state.msr_apicbase;
        self.fd.set_sregs(&sregs)?;
        let lapic = lapic_to_kvm(&state);
        self.fd.set_lapic(&lapic)
    }

    pub(crate) fn write_ctrl_regs_v1(
        &self,
        ctrl: VcpuCtrlRegsV1,
    ) -> Result<()> {
        let mut sregs = self.fd.get_sregs()?;
        sregs.cr0 = ctrl.cr0;
        sregs.cr2 = ctrl.cr2;
        sregs.cr3 = ctrl.cr3;
        sregs.cr4 = ctrl.cr4;
        sregs.efer = ctrl.efer;
        self.fd.set_sregs(&sregs)?;
        if ctrl.xcr0 != 0 {
            let mut xcrs = kvm_xcrs { nr_xcrs: 1, ..Default::default() };
            xcrs.xcrs[0] = kvm_xcr { xcr: 0, reserved: 0, value: ctrl.xcr0 };
            self.fd.set_xcrs(&xcrs)?;
        }
        Ok(())
    }

    pub(crate) fn write_seg_regs_v1(&self, segs: VcpuSegRegsV1) -> Result<()> {
        let mut sregs = self.fd.get_sregs()?;
        let apply = |dst: &mut kvm_segment,
                     src: &crate::vcpu::migrate::SegDesc| {
            let desc = seg_desc {
                base: src.base,
                limit: src.limit,
                access: src.access,
            };
            apply_seg_desc(dst, &desc);
            dst.selector = src.selector;
        };
        apply(&mut sregs.cs, &segs.cs);
        apply(&mut sregs.ds, &segs.ds);
        apply(&mut sregs.es, &segs.es);
        apply(&mut sregs.fs, &segs.fs);
        apply(&mut sregs.gs, &segs.gs);
        apply(&mut sregs.ss, &segs.ss);
        apply(&mut sregs.ldt, &segs.ldtr);
        apply(&mut sregs.tr, &segs.tr);
        sregs.gdt.base = segs.gdtr.base;
        sregs.gdt.limit = segs.gdtr.limit as u16;
        sregs.idt.base = segs.idtr.base;
        sregs.idt.limit = segs.idtr.limit as u16;
        self.fd.set_sregs(&sregs)
    }
}

fn leaf_uses_subleaf(leaf: u32) -> bool {
    matches!(
        leaf,
        0x4 | 0x7
            | 0xb
            | 0xd
            | 0xf
            | 0x10
            | 0x12
            | 0x14
            | 0x17
            | 0x18
            | 0x1d
            | 0x1e
            | 0x1f
            | 0x8000_001d
            | 0x8000_0020
            | 0x8000_0026
    )
}

fn seg_from_kvm(seg: &kvm_segment) -> seg_desc {
    let mut access: u32 = u32::from(seg.type_ & 0xf)
        | (u32::from(seg.s & 1) << 4)
        | (u32::from(seg.dpl & 3) << 5)
        | (u32::from(seg.present & 1) << 7)
        | (u32::from(seg.avl & 1) << 12)
        | (u32::from(seg.l & 1) << 13)
        | (u32::from(seg.db & 1) << 14)
        | (u32::from(seg.g & 1) << 15)
        | (u32::from(seg.unusable & 1) << 16);
    if seg.unusable != 0 {
        access |= 1 << 16;
    }
    seg_desc { base: seg.base, limit: seg.limit, access }
}

fn apply_seg_desc(dst: &mut kvm_segment, src: &seg_desc) {
    dst.base = src.base;
    dst.limit = src.limit;
    dst.type_ = (src.access & 0xf) as u8;
    dst.s = ((src.access >> 4) & 1) as u8;
    dst.dpl = ((src.access >> 5) & 3) as u8;
    dst.present = ((src.access >> 7) & 1) as u8;
    dst.avl = ((src.access >> 12) & 1) as u8;
    dst.l = ((src.access >> 13) & 1) as u8;
    dst.db = ((src.access >> 14) & 1) as u8;
    dst.g = ((src.access >> 15) & 1) as u8;
    dst.unusable = ((src.access >> 16) & 1) as u8;
}
