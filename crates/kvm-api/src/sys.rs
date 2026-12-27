// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Raw Linux x86_64 KVM ioctl constants and ABI structures.
//!
//! Layout and ioctl values match `<linux/kvm.h>` and `<asm/kvm.h>` on x86_64.

#![allow(non_camel_case_types, dead_code)]

use std::os::raw::c_void;

pub const KVM_API_VERSION: u32 = 12;

// System ioctls (issued on /dev/kvm)
pub const KVM_GET_API_VERSION: u64 = 0xae00;
pub const KVM_CREATE_VM: u64 = 0xae01;
pub const KVM_GET_MSR_INDEX_LIST: u64 = 0xc004_ae02;
pub const KVM_CHECK_EXTENSION: u64 = 0xae03;
pub const KVM_GET_VCPU_MMAP_SIZE: u64 = 0xae04;
pub const KVM_GET_SUPPORTED_CPUID: u64 = 0xc008_ae05;
pub const KVM_GET_EMULATED_CPUID: u64 = 0xc008_ae09;

// VM ioctls (issued on VM fd)
pub const KVM_CREATE_VCPU: u64 = 0xae41;
pub const KVM_GET_DIRTY_LOG: u64 = 0x4010_ae42;
pub const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020_ae46;
pub const KVM_SET_TSS_ADDR: u64 = 0xae47;
pub const KVM_SET_IDENTITY_MAP_ADDR: u64 = 0x4008_ae48;
pub const KVM_CREATE_IRQCHIP: u64 = 0xae60;
pub const KVM_IRQ_LINE: u64 = 0x4008_ae61;
pub const KVM_GET_IRQCHIP: u64 = 0xc208_ae62;
pub const KVM_SET_IRQCHIP: u64 = 0x8208_ae63;
pub const KVM_CREATE_PIT2: u64 = 0x4040_ae77;
pub const KVM_SET_CLOCK: u64 = 0x4030_ae7b;
pub const KVM_GET_CLOCK: u64 = 0x8030_ae7c;
pub const KVM_GET_PIT2: u64 = 0x8070_ae9f;
pub const KVM_SET_PIT2: u64 = 0x4070_aea0;
pub const KVM_ENABLE_CAP: u64 = 0x4068_aea3;
pub const KVM_SIGNAL_MSI: u64 = 0x4020_aea5;
pub const KVM_CLEAR_DIRTY_LOG: u64 = 0xc018_aec0;
pub const KVM_X86_SET_MSR_FILTER: u64 = 0x4188_aec6;

// vCPU ioctls (issued on vCPU fd)
pub const KVM_RUN: u64 = 0xae80;
pub const KVM_GET_REGS: u64 = 0x8090_ae81;
pub const KVM_SET_REGS: u64 = 0x4090_ae82;
pub const KVM_GET_SREGS: u64 = 0x8138_ae83;
pub const KVM_SET_SREGS: u64 = 0x4138_ae84;
pub const KVM_GET_MSRS: u64 = 0xc008_ae88;
pub const KVM_SET_MSRS: u64 = 0x4008_ae89;
pub const KVM_GET_FPU: u64 = 0x81a0_ae8c;
pub const KVM_SET_FPU: u64 = 0x41a0_ae8d;
pub const KVM_GET_LAPIC: u64 = 0x8400_ae8e;
pub const KVM_SET_LAPIC: u64 = 0x4400_ae8f;
pub const KVM_SET_CPUID2: u64 = 0x4008_ae90;
pub const KVM_GET_CPUID2: u64 = 0xc008_ae91;
pub const KVM_GET_MP_STATE: u64 = 0x8004_ae98;
pub const KVM_SET_MP_STATE: u64 = 0x4004_ae99;
pub const KVM_NMI: u64 = 0xae9a;
pub const KVM_GET_VCPU_EVENTS: u64 = 0x8040_ae9f;
pub const KVM_SET_VCPU_EVENTS: u64 = 0x4040_aea0;
pub const KVM_GET_DEBUGREGS: u64 = 0x8080_aea1;
pub const KVM_SET_DEBUGREGS: u64 = 0x4080_aea2;
pub const KVM_SET_TSC_KHZ: u64 = 0xaea2;
pub const KVM_GET_TSC_KHZ: u64 = 0xaea3;
pub const KVM_GET_XSAVE: u64 = 0x9000_aea4;
pub const KVM_SET_XSAVE: u64 = 0x5000_aea5;
pub const KVM_GET_XCRS: u64 = 0x8188_aea6;
pub const KVM_SET_XCRS: u64 = 0x4188_aea7;
pub const KVM_GET_SREGS2: u64 = 0x8140_aecc;
pub const KVM_SET_SREGS2: u64 = 0x4140_aecd;

// Capabilities (KVM_CHECK_EXTENSION / KVM_ENABLE_CAP)
pub const KVM_CAP_IRQCHIP: u32 = 0;
pub const KVM_CAP_EXT_CPUID: u32 = 7;
pub const KVM_CAP_NR_VCPUS: u32 = 9;
pub const KVM_CAP_MP_STATE: u32 = 14;
pub const KVM_CAP_PIT2: u32 = 33;
pub const KVM_CAP_ADJUST_CLOCK: u32 = 39;
pub const KVM_CAP_VCPU_EVENTS: u32 = 41;
pub const KVM_CAP_DEBUGREGS: u32 = 50;
pub const KVM_CAP_XSAVE: u32 = 55;
pub const KVM_CAP_XCRS: u32 = 56;
pub const KVM_CAP_TSC_CONTROL: u32 = 60;
pub const KVM_CAP_GET_TSC_KHZ: u32 = 61;
pub const KVM_CAP_MAX_VCPUS: u32 = 66;
pub const KVM_CAP_SIGNAL_MSI: u32 = 77;
pub const KVM_CAP_READONLY_MEM: u32 = 81;
pub const KVM_CAP_SPLIT_IRQCHIP: u32 = 121;
pub const KVM_CAP_MAX_VCPU_ID: u32 = 128;
pub const KVM_CAP_X2APIC_API: u32 = 129;
pub const KVM_CAP_IMMEDIATE_EXIT: u32 = 136;
pub const KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2: u32 = 168;
pub const KVM_CAP_X86_USER_SPACE_MSR: u32 = 188;
pub const KVM_CAP_X86_MSR_FILTER: u32 = 189;
pub const KVM_CAP_DISABLE_QUIRKS2: u32 = 213;

// Memory region flags
pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_MEM_READONLY: u32 = 1 << 1;

// PIT2 flags
pub const KVM_PIT_SPEAKER_DUMMY: u32 = 1;

// IRQCHIP IDs
pub const KVM_IRQCHIP_PIC_MASTER: u32 = 0;
pub const KVM_IRQCHIP_PIC_SLAVE: u32 = 1;
pub const KVM_IRQCHIP_IOAPIC: u32 = 2;
pub const KVM_IOAPIC_NUM_PINS: usize = 24;

// X2APIC API flags
pub const KVM_X2APIC_API_USE_32BIT_IDS: u64 = 1 << 0;
pub const KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK: u64 = 1 << 1;

// CPUID entry flags
pub const KVM_CPUID_FLAG_SIGNIFCANT_INDEX: u32 = 1 << 0;
pub const KVM_CPUID_FLAG_STATEFUL_FUNC: u32 = 1 << 1;
pub const KVM_CPUID_FLAG_STATE_READ_NEXT: u32 = 1 << 2;

// MP states
pub const KVM_MP_STATE_RUNNABLE: u32 = 0;
pub const KVM_MP_STATE_UNINITIALIZED: u32 = 1;
pub const KVM_MP_STATE_INIT_RECEIVED: u32 = 2;
pub const KVM_MP_STATE_HALTED: u32 = 3;
pub const KVM_MP_STATE_SIPI_RECEIVED: u32 = 4;

// VCPU event valid flags
pub const KVM_VCPUEVENT_VALID_NMI_PENDING: u32 = 0x0000_0001;
pub const KVM_VCPUEVENT_VALID_SIPI_VECTOR: u32 = 0x0000_0002;
pub const KVM_VCPUEVENT_VALID_SHADOW: u32 = 0x0000_0004;
pub const KVM_VCPUEVENT_VALID_SMM: u32 = 0x0000_0008;
pub const KVM_VCPUEVENT_VALID_PAYLOAD: u32 = 0x0000_0010;
pub const KVM_VCPUEVENT_VALID_TRIPLE_FAULT: u32 = 0x0000_0020;

// Interrupt shadow flags
pub const KVM_X86_SHADOW_INT_MOV_SS: u8 = 0x01;
pub const KVM_X86_SHADOW_INT_STI: u8 = 0x02;

// MSR exit reasons & filter flags
pub const KVM_MSR_EXIT_REASON_INVAL: u64 = 1 << 0;
pub const KVM_MSR_EXIT_REASON_UNKNOWN: u64 = 1 << 1;
pub const KVM_MSR_EXIT_REASON_FILTER: u64 = 1 << 2;

pub const KVM_MSR_FILTER_READ: u32 = 1 << 0;
pub const KVM_MSR_FILTER_WRITE: u32 = 1 << 1;
pub const KVM_MSR_FILTER_DEFAULT_ALLOW: u32 = 0;
pub const KVM_MSR_FILTER_DEFAULT_DENY: u32 = 1 << 0;
pub const KVM_MSR_FILTER_MAX_RANGES: usize = 16;

// Exit reasons
pub const KVM_EXIT_UNKNOWN: u32 = 0;
pub const KVM_EXIT_EXCEPTION: u32 = 1;
pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HYPERCALL: u32 = 3;
pub const KVM_EXIT_DEBUG: u32 = 4;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_IRQ_WINDOW_OPEN: u32 = 7;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTR: u32 = 10;
pub const KVM_EXIT_SET_TPR: u32 = 11;
pub const KVM_EXIT_TPR_ACCESS: u32 = 12;
pub const KVM_EXIT_NMI: u32 = 16;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;
pub const KVM_EXIT_SYSTEM_EVENT: u32 = 24;
pub const KVM_EXIT_X86_RDMSR: u32 = 29;
pub const KVM_EXIT_X86_WRMSR: u32 = 30;
pub const KVM_EXIT_X86_BUS_LOCK: u32 = 33;

// IO direction
pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

// System events
pub const KVM_SYSTEM_EVENT_SHUTDOWN: u32 = 1;
pub const KVM_SYSTEM_EVENT_RESET: u32 = 2;
pub const KVM_SYSTEM_EVENT_CRASH: u32 = 3;

// Internal error suberrors
pub const KVM_INTERNAL_ERROR_EMULATION: u32 = 1;
pub const KVM_INTERNAL_ERROR_SIMUL_EX: u32 = 2;
pub const KVM_INTERNAL_ERROR_DELIVERY_EV: u32 = 3;
pub const KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON: u32 = 4;
pub const KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES: u64 = 1 << 0;

pub const KVM_APIC_REG_SIZE: usize = 0x400;
pub const KVM_MAX_XCRS: usize = 16;
pub const KVM_NR_INTERRUPTS: usize = 256;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_userspace_memory_region {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union kvm_dirty_log_bitmap {
    pub dirty_bitmap: *mut c_void,
    pub padding2: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_dirty_log {
    pub slot: u32,
    pub padding1: u32,
    pub bitmap: kvm_dirty_log_bitmap,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_clear_dirty_log {
    pub slot: u32,
    pub num_pages: u32,
    pub first_page: u64,
    pub bitmap: kvm_dirty_log_bitmap,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_irq_level {
    pub irq: u32,
    pub level: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_pic_state {
    pub last_irr: u8,
    pub irr: u8,
    pub imr: u8,
    pub isr: u8,
    pub priority_add: u8,
    pub irq_base: u8,
    pub read_reg_select: u8,
    pub poll: u8,
    pub special_mask: u8,
    pub init_state: u8,
    pub auto_eoi: u8,
    pub rotate_on_auto_eoi: u8,
    pub special_fully_nested_mode: u8,
    pub init4: u8,
    pub elcr: u8,
    pub elcr_mask: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_ioapic_state {
    pub base_address: u64,
    pub ioregsel: u32,
    pub id: u32,
    pub irr: u32,
    pub pad: u32,
    pub redirtbl: [u64; KVM_IOAPIC_NUM_PINS],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union kvm_irqchip_chip {
    pub dummy: [u8; 512],
    pub pic: kvm_pic_state,
    pub ioapic: kvm_ioapic_state,
}

impl Default for kvm_irqchip_chip {
    fn default() -> Self {
        Self { dummy: [0u8; 512] }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct kvm_irqchip {
    pub chip_id: u32,
    pub pad: u32,
    pub chip: kvm_irqchip_chip,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_pit_config {
    pub flags: u32,
    pub pad: [u32; 15],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_pit_channel_state {
    pub count: u32,
    pub latched_count: u16,
    pub count_latched: u8,
    pub status_latched: u8,
    pub status: u8,
    pub read_state: u8,
    pub write_state: u8,
    pub write_latch: u8,
    pub rw_mode: u8,
    pub mode: u8,
    pub bcd: u8,
    pub gate: u8,
    pub count_load_time: i64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_pit_state2 {
    pub channels: [kvm_pit_channel_state; 3],
    pub flags: u32,
    pub reserved: [u32; 9],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_msi {
    pub address_lo: u32,
    pub address_hi: u32,
    pub data: u32,
    pub flags: u32,
    pub devid: u32,
    pub pad: [u8; 12],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_clock_data {
    pub clock: u64,
    pub flags: u32,
    pub pad0: u32,
    pub realtime: u64,
    pub host_tsc: u64,
    pub pad: [u32; 4],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct kvm_enable_cap {
    pub cap: u32,
    pub flags: u32,
    pub args: [u64; 4],
    pub pad: [u8; 64],
}

impl Default for kvm_enable_cap {
    fn default() -> Self {
        Self { cap: 0, flags: 0, args: [0; 4], pad: [0; 64] }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_regs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_dtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_sregs {
    pub cs: kvm_segment,
    pub ds: kvm_segment,
    pub es: kvm_segment,
    pub fs: kvm_segment,
    pub gs: kvm_segment,
    pub ss: kvm_segment,
    pub tr: kvm_segment,
    pub ldt: kvm_segment,
    pub gdt: kvm_dtable,
    pub idt: kvm_dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; KVM_NR_INTERRUPTS.div_ceil(64)],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_sregs2 {
    pub cs: kvm_segment,
    pub ds: kvm_segment,
    pub es: kvm_segment,
    pub fs: kvm_segment,
    pub gs: kvm_segment,
    pub ss: kvm_segment,
    pub tr: kvm_segment,
    pub ldt: kvm_segment,
    pub gdt: kvm_dtable,
    pub idt: kvm_dtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub flags: u64,
    pub pdptrs: [u64; 4],
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct kvm_fpu {
    pub fpr: [[u8; 16]; 8],
    pub fcw: u16,
    pub fsw: u16,
    pub ftwx: u8,
    pub pad1: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
    pub xmm: [[u8; 16]; 16],
    pub mxcsr: u32,
    pub pad2: u32,
}

impl Default for kvm_fpu {
    fn default() -> Self {
        Self {
            fpr: [[0; 16]; 8],
            fcw: 0x037f,
            fsw: 0,
            ftwx: 0,
            pad1: 0,
            last_opcode: 0,
            last_ip: 0,
            last_dp: 0,
            xmm: [[0; 16]; 16],
            mxcsr: 0x1f80,
            pad2: 0,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_xsave {
    pub region: [u32; 1024],
}

impl Default for kvm_xsave {
    fn default() -> Self {
        Self { region: [0; 1024] }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_xcr {
    pub xcr: u32,
    pub reserved: u32,
    pub value: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_xcrs {
    pub nr_xcrs: u32,
    pub flags: u32,
    pub xcrs: [kvm_xcr; KVM_MAX_XCRS],
    pub padding: [u64; 16],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_debugregs {
    pub db: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
    pub flags: u64,
    pub reserved: [u64; 9],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_msr_entry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_msrs {
    pub nmsrs: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_msr_list {
    pub nmsrs: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct kvm_msr_filter_range {
    pub flags: u32,
    pub nmsrs: u32,
    pub base: u32,
    pub bitmap: *mut u8,
}

impl Default for kvm_msr_filter_range {
    fn default() -> Self {
        Self { flags: 0, nmsrs: 0, base: 0, bitmap: std::ptr::null_mut() }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct kvm_msr_filter {
    pub flags: u32,
    pub ranges: [kvm_msr_filter_range; KVM_MSR_FILTER_MAX_RANGES],
}

impl Default for kvm_msr_filter {
    fn default() -> Self {
        Self {
            flags: 0,
            ranges: [kvm_msr_filter_range::default();
                KVM_MSR_FILTER_MAX_RANGES],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_cpuid_entry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_cpuid2 {
    pub nent: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_lapic_state {
    pub regs: [u8; KVM_APIC_REG_SIZE],
}

impl Default for kvm_lapic_state {
    fn default() -> Self {
        Self { regs: [0; KVM_APIC_REG_SIZE] }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_mp_state {
    pub mp_state: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events_exception {
    pub injected: u8,
    pub nr: u8,
    pub has_error_code: u8,
    pub pending: u8,
    pub error_code: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events_interrupt {
    pub injected: u8,
    pub nr: u8,
    pub soft: u8,
    pub shadow: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events_nmi {
    pub injected: u8,
    pub pending: u8,
    pub masked: u8,
    pub pad: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events_smi {
    pub smm: u8,
    pub pending: u8,
    pub smm_inside_nmi: u8,
    pub latched_init: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events_triple_fault {
    pub pending: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_vcpu_events {
    pub exception: kvm_vcpu_events_exception,
    pub interrupt: kvm_vcpu_events_interrupt,
    pub nmi: kvm_vcpu_events_nmi,
    pub sipi_vector: u32,
    pub flags: u32,
    pub smi: kvm_vcpu_events_smi,
    pub triple_fault: kvm_vcpu_events_triple_fault,
    pub reserved: [u8; 26],
    pub exception_has_payload: u8,
    pub exception_payload: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_sync_regs {
    pub regs: kvm_regs,
    pub sregs: kvm_sregs,
    pub events: kvm_vcpu_events,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_hw {
    pub hardware_exit_reason: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_fail_entry {
    pub hardware_entry_failure_reason: u64,
    pub cpu: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_ex {
    pub exception: u32,
    pub error_code: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_io {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    pub data_offset: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_debug_exit_arch {
    pub exception: u32,
    pub pad: u32,
    pub pc: u64,
    pub dr6: u64,
    pub dr7: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_mmio {
    pub phys_addr: u64,
    pub data: [u8; 8],
    pub len: u32,
    pub is_write: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_internal {
    pub suberror: u32,
    pub ndata: u32,
    pub data: [u64; 16],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_emulation_failure {
    pub suberror: u32,
    pub ndata: u32,
    pub flags: u64,
    pub insn_size: u8,
    pub insn_bytes: [u8; 15],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union kvm_run_system_event_data {
    pub flags: u64,
    pub data: [u64; 16],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_run_system_event {
    pub type_: u32,
    pub ndata: u32,
    pub data: kvm_run_system_event_data,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct kvm_run_msr {
    pub error: u8,
    pub pad: [u8; 7],
    pub reason: u32,
    pub index: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union kvm_run_union {
    pub hw: kvm_run_hw,
    pub fail_entry: kvm_run_fail_entry,
    pub ex: kvm_run_ex,
    pub io: kvm_run_io,
    pub debug: kvm_debug_exit_arch,
    pub mmio: kvm_run_mmio,
    pub internal: kvm_run_internal,
    pub emulation_failure: kvm_run_emulation_failure,
    pub system_event: kvm_run_system_event,
    pub msr: kvm_run_msr,
    pub padding: [u8; 256],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union kvm_run_sync_regs {
    pub regs: kvm_sync_regs,
    pub padding: [u8; 2048],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct kvm_run {
    pub request_interrupt_window: u8,
    pub immediate_exit: u8,
    pub padding1: [u8; 6],

    pub exit_reason: u32,
    pub ready_for_interrupt_injection: u8,
    pub if_flag: u8,
    pub flags: u16,

    pub cr8: u64,
    pub apic_base: u64,

    pub u: kvm_run_union,

    pub kvm_valid_regs: u64,
    pub kvm_dirty_regs: u64,
    pub s: kvm_run_sync_regs,
}
