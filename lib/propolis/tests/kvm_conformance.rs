// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exhaustive low-level KVM / bhyve-parity conformance test suite for Propolis's
//! Linux KVM port.

#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpuid_utils::{CpuidIdent, CpuidSet, CpuidValues};
use propolis::bhyve_api::{seg_desc, vm_reg_name, VRS_RUN};
use propolis::block::{self, Backend};
use propolis::common::{
    GuestAddr, GuestRegion, Lifecycle, RWOp, MB, PAGE_SIZE,
};
use propolis::cpuid::{Specializer, TopoKind};
use propolis::enlightenment::hyperv::{self, HyperV};
use propolis::enlightenment::Enlightenment;
use propolis::exits::{self, Suspend, VmEntry, VmExitKind};
use propolis::hw::bhyve::BhyveHpet;
use propolis::hw::chipset::{i440fx, Chipset};
use propolis::hw::nvme::PciNvme;
use propolis::hw::pci;
use propolis::intr_pins::FuncPin;
use propolis::migrate::{
    MigrateCtx, Migrator, PayloadOffer, PayloadOffers, PayloadOutputs,
};
use propolis::pio::PioFn;
use propolis::vcpu::Vcpu;
use propolis::vmm::time::{
    adjust_time_data, export_time_data, host_time_snapshot, import_time_data,
};
use propolis::vmm::{Builder, CreateOpts, Machine};
use propolis_types::CpuidVendor;
use slog::{Discard, Logger};

const ROM_SIZE: usize = 64 * 1024;
const ROM_BASE: usize = 0x1_0000_0000 - ROM_SIZE;
const LOWMEM_SIZE: usize = 16 * MB;

fn have_kvm() -> bool {
    std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

fn discard_log() -> Logger {
    Logger::root(Discard, slog::o!())
}

fn write_rom(machine: &Machine, offset: usize, code: &[u8]) {
    let mem = machine.acc_mem.access().unwrap();
    let rom = mem.direct_writable_region_by_name("bootrom").unwrap();
    let sub = rom.subregion(offset, code.len()).unwrap();
    assert_eq!(sub.write_bytes(code).unwrap(), code.len());
}

fn read_rom(machine: &Machine, offset: usize, len: usize) -> Vec<u8> {
    let mem = machine.acc_mem.access().unwrap();
    let sub = mem
        .readable_region(&GuestRegion(
            GuestAddr((ROM_BASE + offset) as u64),
            len,
        ))
        .unwrap();
    let mut buf = vec![0u8; len];
    assert_eq!(sub.read_bytes(&mut buf).unwrap(), len);
    buf
}

fn write_ram(machine: &Machine, gpa: u64, data: &[u8]) {
    let mem = machine.acc_mem.access().unwrap();
    let sub =
        mem.writable_region(&GuestRegion(GuestAddr(gpa), data.len())).unwrap();
    assert_eq!(sub.write_bytes(data).unwrap(), data.len());
}

fn read_ram(machine: &Machine, gpa: u64, len: usize) -> Vec<u8> {
    let mem = machine.acc_mem.access().unwrap();
    let sub = mem.readable_region(&GuestRegion(GuestAddr(gpa), len)).unwrap();
    let mut buf = vec![0u8; len];
    assert_eq!(sub.read_bytes(&mut buf).unwrap(), len);
    buf
}

fn read_ram_u32(machine: &Machine, gpa: u64) -> u32 {
    let b = read_ram(machine, gpa, 4);
    u32::from_le_bytes(b.try_into().unwrap())
}

fn read_ram_u64(machine: &Machine, gpa: u64) -> u64 {
    let b = read_ram(machine, gpa, 8);
    u64::from_le_bytes(b.try_into().unwrap())
}

fn copy_ram(src: &Machine, dst: &Machine, gpa: u64, len: usize) {
    let buf = read_ram(src, gpa, len);
    write_ram(dst, gpa, &buf);
}

fn run_vcpu_until(
    vcpu: &Vcpu,
    max_exits: usize,
    stop: impl Fn() -> bool,
) -> Option<Suspend> {
    let mut entry = VmEntry::Run;
    for _ in 0..max_exits {
        if stop() {
            return None;
        }
        let exit = vcpu.run(&entry, false).expect("vcpu.run succeeded");
        if let VmExitKind::Suspended(detail) = exit.kind {
            return Some(detail.kind);
        }
        entry = vcpu.process_vmexit(&exit).unwrap_or_else(|| match exit.kind {
            VmExitKind::Inout(pio) => {
                VmEntry::InoutFulfill(exits::InoutRes::emulate_failed(&pio))
            }
            VmExitKind::Mmio(mmio) => {
                VmEntry::MmioFulfill(exits::MmioRes::emulate_failed(&mmio))
            }
            other => panic!(
                "unexpected unhandled VM exit at rip={:#x}: {:?}",
                exit.rip, other
            ),
        });
    }
    panic!("vcpu exceeded {max_exits} exits without stopping");
}

struct TestChipset {
    hb: Arc<i440fx::I440FxHostBridge>,
    lpc: Arc<i440fx::Piix3Lpc>,
    pm: Arc<i440fx::Piix3PM>,
    hpet: Arc<BhyveHpet>,
    halted: Arc<AtomicBool>,
    reset: Arc<AtomicBool>,
}

impl TestChipset {
    fn reset_devices(&self) {
        self.reset.store(false, Ordering::SeqCst);
        self.halted.store(false, Ordering::SeqCst);
        self.hb.reset();
        self.lpc.reset();
        self.pm.reset();
        self.hpet.reset();
    }
}

fn attach_chipset(machine: &Machine) -> TestChipset {
    let halted = Arc::new(AtomicBool::new(false));
    let reset = Arc::new(AtomicBool::new(false));

    let halted_c = halted.clone();
    let power_pin = Arc::new(FuncPin::new(Box::new(move |rising| {
        if rising {
            halted_c.store(true, Ordering::SeqCst);
        }
    })));
    let reset_c = reset.clone();
    let reset_pin = Arc::new(FuncPin::new(Box::new(move |rising| {
        if rising {
            reset_c.store(true, Ordering::SeqCst);
        }
    })));

    let pci_topo = propolis::hw::pci::topology::Builder::new()
        .finish(machine)
        .unwrap()
        .topology;
    let hb = i440fx::I440FxHostBridge::create(
        pci_topo,
        i440fx::Opts {
            power_pin: Some(power_pin),
            reset_pin: Some(reset_pin),
            enable_pcie: false,
        },
    );
    let lpc = i440fx::Piix3Lpc::create(machine.hdl.clone());
    let pm = i440fx::Piix3PM::create(
        machine.hdl.clone(),
        hb.power_pin(),
        lpc.sci_pin(),
        discard_log(),
    );

    hb.pci_attach(
        i440fx::DEFAULT_HB_BDF,
        hb.clone(),
        lpc.route_lintr(i440fx::DEFAULT_HB_BDF),
    );
    hb.pci_attach(
        i440fx::DEFAULT_LPC_BDF,
        lpc.clone(),
        lpc.route_lintr(i440fx::DEFAULT_LPC_BDF),
    );
    hb.pci_attach(
        i440fx::DEFAULT_PM_BDF,
        pm.clone(),
        lpc.route_lintr(i440fx::DEFAULT_PM_BDF),
    );

    hb.attach(machine);
    lpc.attach(&machine.bus_pio);
    pm.attach(&machine.bus_pio);

    lpc.rtc.memsize_to_nvram(LOWMEM_SIZE as u32, 0).unwrap();
    lpc.rtc.set_time(Duration::from_secs(1_700_000_000)).unwrap();

    let hpet = BhyveHpet::create(machine.hdl.clone());

    hb.start().unwrap();
    lpc.start().unwrap();
    pm.start().unwrap();
    hpet.start().unwrap();

    TestChipset { hb, lpc, pm, hpet, halted, reset }
}

fn export_devices(
    machine: &Machine,
    devs: &[&dyn Lifecycle],
) -> Vec<Vec<(String, u32, String)>> {
    let mem = machine.acc_mem.access().unwrap();
    let ctx = MigrateCtx { mem: &mem };
    let mut exported = Vec::with_capacity(devs.len());
    for dev in devs {
        let mut payloads = Vec::new();
        match dev.migrate() {
            Migrator::Single(m) => {
                let out = m.export(&ctx).unwrap();
                payloads.push((
                    out.kind.to_string(),
                    out.version,
                    serde_json::to_string(&out.payload).unwrap(),
                ));
            }
            Migrator::Multi(m) => {
                let mut outs = PayloadOutputs::new();
                m.export(&mut outs, &ctx).unwrap();
                for out in outs {
                    payloads.push((
                        out.kind.to_string(),
                        out.version,
                        serde_json::to_string(&out.payload).unwrap(),
                    ));
                }
            }
            Migrator::Empty => {}
            Migrator::NonMigratable => panic!("device not migratable"),
        }
        exported.push(payloads);
    }
    exported
}

fn import_devices(
    machine: &Machine,
    devs: &[&dyn Lifecycle],
    exported: &[Vec<(String, u32, String)>],
) {
    let mem = machine.acc_mem.access().unwrap();
    let ctx = MigrateCtx { mem: &mem };
    for (dev, payloads) in devs.iter().zip(exported.iter()) {
        match dev.migrate() {
            Migrator::Single(m) => {
                let p = &payloads[0];
                let mut de = serde_json::Deserializer::from_str(&p.2);
                let offer = PayloadOffer {
                    kind: &p.0,
                    version: p.1,
                    payload: Box::new(<dyn erased_serde::Deserializer>::erase(
                        &mut de,
                    )),
                };
                m.import(offer, &ctx).unwrap();
            }
            Migrator::Multi(m) => {
                let mut desers: Vec<_> = payloads
                    .iter()
                    .map(|p| serde_json::Deserializer::from_str(&p.2))
                    .collect();
                let offers =
                    payloads.iter().zip(desers.iter_mut()).map(|(p, de)| {
                        PayloadOffer {
                            kind: &p.0,
                            version: p.1,
                            payload: Box::new(
                                <dyn erased_serde::Deserializer>::erase(de),
                            ),
                        }
                    });
                let mut offers = PayloadOffers::new(offers);
                m.import(&mut offers, &ctx).unwrap();
            }
            Migrator::Empty => {}
            Migrator::NonMigratable => panic!("device not migratable"),
        }
    }
}

/// Set up 64-bit identity-mapped paging tables for low 2 MiB + optional 2 MiB
/// MMIO pages in the 3-4 GiB range (`0xc000_0000..0x1_0000_0000`).
///
/// Layout:
/// - `0x1000`: PML4
/// - `0x2000`: PDPT
/// - `0x3000`: PD0 (covers 0..1 GiB, maps 0..2 MiB)
/// - `0x6000`: PD3 (covers 3..4 GiB, maps any requested 2 MiB MMIO pages)
/// - `0x4000`: 64-bit GDT (null, 0x08 code64, 0x10 data64)
fn write_long_mode_tables(machine: &Machine, mmio_2m_addrs: &[u64]) {
    write_ram(machine, 0x1000, &0x2003u64.to_le_bytes());
    write_ram(machine, 0x2000, &0x3003u64.to_le_bytes());
    write_ram(machine, 0x3000, &0x0083u64.to_le_bytes());

    if !mmio_2m_addrs.is_empty() {
        // PDPT[3] covers 0xc000_0000..0x1_0000_0000.
        write_ram(machine, 0x2000 + 3 * 8, &0x6003u64.to_le_bytes());
        for &addr in mmio_2m_addrs {
            assert!(
                (0xc000_0000..0x1_0000_0000).contains(&addr),
                "MMIO addr {addr:#x} out of 3..4 GiB range"
            );
            let aligned = addr & !0x1f_ffff;
            let idx = (aligned - 0xc000_0000) / 0x20_0000;
            // Present | Writable | PCD | PS (2 MiB page)
            let pde = aligned | 0x0093;
            write_ram(machine, 0x6000 + idx * 8, &pde.to_le_bytes());
        }
    }

    let mut gdt = Vec::new();
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0x00af_9a00_0000_ffffu64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9200_0000_ffffu64.to_le_bytes());
    write_ram(machine, 0x4000, &gdt);
}

fn install_idt64_gate(
    machine: &Machine,
    idt_base: u64,
    vector: u8,
    handler: u64,
) {
    let mut ent = [0u8; 16];
    ent[0..2].copy_from_slice(&(handler as u16).to_le_bytes());
    ent[2..4].copy_from_slice(&0x0008u16.to_le_bytes());
    ent[4] = 0; // IST = 0
    ent[5] = 0x8e; // Present, DPL=0, 64-bit interrupt gate
    ent[6..8].copy_from_slice(&((handler >> 16) as u16).to_le_bytes());
    ent[8..12].copy_from_slice(&((handler >> 32) as u32).to_le_bytes());
    write_ram(machine, idt_base + u64::from(vector) * 16, &ent);
}

fn setup_vcpu_long_mode64(
    vcpu: &Vcpu,
    rip: u64,
    rsp: u64,
    pml4: u64,
    gdt_base: u64,
    idt_base: u64,
    enable_sse: bool,
) {
    vcpu.activate().unwrap();
    vcpu.reboot_state().unwrap();
    vcpu.set_cpuid(CpuidSet::new(CpuidVendor::Amd)).unwrap();
    vcpu.set_default_capabs().unwrap();
    vcpu.set_run_state(VRS_RUN, None).unwrap();

    let mut cr4: u64 = 1 << 5; // PAE
    if enable_sse {
        cr4 |= (1 << 9) | (1 << 10); // OSFXSR | OSXMMEXCPT
    }
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR3, pml4).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR4, cr4).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_EFER, 1 << 8).unwrap(); // LME
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x8000_0033).unwrap(); // PG|NE|ET|MP|PE
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_EFER, (1 << 8) | (1 << 10)).unwrap(); // LME|LMA

    let cs = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xa09b };
    let ds = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc093 };
    vcpu.set_segreg(vm_reg_name::VM_REG_GUEST_CS, &cs).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CS, 0x08).unwrap();
    for seg_reg in [
        vm_reg_name::VM_REG_GUEST_DS,
        vm_reg_name::VM_REG_GUEST_ES,
        vm_reg_name::VM_REG_GUEST_FS,
        vm_reg_name::VM_REG_GUEST_GS,
        vm_reg_name::VM_REG_GUEST_SS,
    ] {
        vcpu.set_segreg(seg_reg, &ds).unwrap();
        vcpu.set_reg(seg_reg, 0x10).unwrap();
    }
    vcpu.set_segreg(
        vm_reg_name::VM_REG_GUEST_GDTR,
        &seg_desc { base: gdt_base, limit: 0x17, access: 0 },
    )
    .unwrap();
    vcpu.set_segreg(
        vm_reg_name::VM_REG_GUEST_IDTR,
        &seg_desc { base: idt_base, limit: 0xfff, access: 0 },
    )
    .unwrap();

    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RIP, rip).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RSP, rsp).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2).unwrap();
}

fn setup_vcpu_protected_mode32_with_cpuid(
    vcpu: &Vcpu,
    rip: u64,
    rsp: u64,
    cpuid: CpuidSet,
) {
    vcpu.activate().unwrap();
    vcpu.reboot_state().unwrap();
    vcpu.set_cpuid(cpuid).unwrap();
    vcpu.set_default_capabs().unwrap();
    vcpu.set_run_state(VRS_RUN, None).unwrap();

    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x11).unwrap();

    let cs = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc09b };
    let ds = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc093 };
    vcpu.set_segreg(vm_reg_name::VM_REG_GUEST_CS, &cs).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CS, 0x08).unwrap();
    for seg_reg in [
        vm_reg_name::VM_REG_GUEST_DS,
        vm_reg_name::VM_REG_GUEST_ES,
        vm_reg_name::VM_REG_GUEST_FS,
        vm_reg_name::VM_REG_GUEST_GS,
        vm_reg_name::VM_REG_GUEST_SS,
    ] {
        vcpu.set_segreg(seg_reg, &ds).unwrap();
        vcpu.set_reg(seg_reg, 0x10).unwrap();
    }

    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RIP, rip).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RSP, rsp).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2).unwrap();
}

fn setup_vcpu_protected_mode32(vcpu: &Vcpu, rip: u64) {
    setup_vcpu_protected_mode32_with_cpuid(
        vcpu,
        rip,
        0x7000,
        CpuidSet::new(CpuidVendor::Amd),
    );
}

fn emit_acpi_soft_off_32(code: &mut Vec<u8>) {
    code.extend_from_slice(&[
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ]);
}

fn emit_acpi_soft_off_64(code: &mut Vec<u8>) {
    code.extend_from_slice(&[
        0x66, 0xba, 0x04, 0xb0, // mov dx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ]);
}

fn emit_wrmsr64(code: &mut Vec<u8>, msr: u32, val: u64) {
    code.push(0xb9); // mov ecx, imm32
    code.extend_from_slice(&msr.to_le_bytes());
    code.push(0xb8); // mov eax, imm32 (lo)
    code.extend_from_slice(&(val as u32).to_le_bytes());
    code.push(0xba); // mov edx, imm32 (hi)
    code.extend_from_slice(&((val >> 32) as u32).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x30]); // wrmsr
}

fn emit_rdmsr_store_rdi64(code: &mut Vec<u8>, msr: u32, disp: i32) {
    code.push(0xb9); // mov ecx, imm32
    code.extend_from_slice(&msr.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x32]); // rdmsr
    code.extend_from_slice(&[0x89, 0x87]); // mov [rdi + disp32], eax
    code.extend_from_slice(&disp.to_le_bytes());
    code.extend_from_slice(&[0x89, 0x97]); // mov [rdi + disp32 + 4], edx
    code.extend_from_slice(&(disp + 4).to_le_bytes());
}

fn dirty_pfns(bitmap: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    for (byte_idx, &b) in bitmap.iter().enumerate() {
        if b == 0 {
            continue;
        }
        for bit in 0..8 {
            if b & (1 << bit) != 0 {
                out.push(byte_idx * 8 + bit);
            }
        }
    }
    out
}

// ============================================================================
// Test 1: Triple fault suspends VM and recovers cleanly on reinitialize
// ============================================================================

#[test]
fn triple_fault_suspends_vm_and_recovers_on_reinit() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-triple-fault", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    // Bootrom code at ROM offset 0x0000 (executed after recovery reinit):
    //   xor ax, ax; mov ds, ax
    //   mov dword [0x500], 0x12345678
    //   ACPI soft-off (0xb004 <- 0x2000)
    let recovery_rom: &[u8] = &[
        0x31, 0xc0, // xor ax, ax
        0x8e, 0xd8, // mov ds, ax
        0x66, 0xc7, 0x06, 0x00, 0x05, 0x78, 0x56, 0x34,
        0x12, // mov dword [0x500], 0x12345678
        0xba, 0x04, 0xb0, // mov dx, 0xb004
        0xb8, 0x00, 0x20, // mov ax, 0x2000
        0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_rom(&machine, 0x0000, recovery_rom);
    write_rom(&machine, ROM_SIZE - 0x10, &[0xe9, 0x0d, 0x00]);

    // Phase 1: Protected mode with IDT limit = 0 and `ud2; int3` -> triple fault!
    write_ram(&machine, 0x10000, &[0x0f, 0x0b, 0xcc]); // ud2; int3
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);
    machine
        .bsp()
        .set_segreg(
            vm_reg_name::VM_REG_GUEST_IDTR,
            &seg_desc { base: 0, limit: 0, access: 0 },
        )
        .unwrap();

    let suspend = run_vcpu_until(machine.bsp(), 64, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(
        matches!(suspend, Some(Suspend::TripleFault(0))),
        "expected Suspend::TripleFault(0), got {:?}",
        suspend
    );
    assert_eq!(read_ram_u32(&machine, 0x500), 0);

    // Phase 2: Reinitialize machine + reset chipset & vCPU, verify clean reboot!
    chipset.reset_devices();
    machine.reinitialize().unwrap();
    machine.vcpu_x86_setup().unwrap();
    machine.bsp().set_cpuid(CpuidSet::new(CpuidVendor::Amd)).unwrap();
    machine.bsp().set_default_capabs().unwrap();

    let suspend2 = run_vcpu_until(machine.bsp(), 128, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(
        suspend2.is_none(),
        "unexpected suspend after recovery: {:?}",
        suspend2
    );
    assert!(chipset.halted.load(Ordering::SeqCst), "recovery boot powered off");
    assert_eq!(
        read_ram_u32(&machine, 0x500),
        0x1234_5678,
        "bootrom recovery payload must have run after reinitialize()"
    );
}

// ============================================================================
// Test 2: NMI injection delivers vector 2 in 64-bit long mode (even with IF=0)
// ============================================================================

#[test]
fn nmi_injection_delivers_vector_2_in_long_mode() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-nmi64", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    let guest_ready = Arc::new(AtomicBool::new(false));
    let guest_ready_pio = guest_ready.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let _ = wo.read_u8();
            guest_ready_pio.store(true, Ordering::SeqCst);
        }
    });
    machine.bus_pio.register(0x300, 1, pio_fn).unwrap();

    write_long_mode_tables(&machine, &[]);
    const MAGIC: u32 = 0x4e4d_4921; // "NMI!"
    const NMI_HANDLER: u64 = 0x11000;
    install_idt64_gate(&machine, 0x5000, 2, NMI_HANDLER);

    // 64-bit NMI handler at 0x11000:
    //   mov dword [0x20000], MAGIC
    //   inc dword [0x20004]
    //   iretq
    let mut nmi_code = Vec::new();
    nmi_code.extend_from_slice(&[0xc7, 0x04, 0x25, 0x00, 0x00, 0x02, 0x00]);
    nmi_code.extend_from_slice(&MAGIC.to_le_bytes());
    nmi_code.extend_from_slice(&[0xff, 0x04, 0x25, 0x04, 0x00, 0x02, 0x00]);
    nmi_code.extend_from_slice(&[0x48, 0xcf]); // iretq
    write_ram(&machine, NMI_HANDLER, &nmi_code);

    // 64-bit main at 0x10000:
    //   cli  (prove NMI is truly non-maskable!)
    //   out 0x300, al (signal host ready)
    //   loop: pause; cmp dword [0x20000], MAGIC; jne loop
    //   ACPI soft-off
    let mut main_code = Vec::new();
    main_code.push(0xfa); // cli
    main_code.extend_from_slice(&[
        0x66, 0xba, 0x00, 0x03, // mov dx, 0x300
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
    ]);
    let loop_start = main_code.len();
    main_code.extend_from_slice(&[0xf3, 0x90]); // pause
    main_code.extend_from_slice(&[0x81, 0x3c, 0x25, 0x00, 0x00, 0x02, 0x00]);
    main_code.extend_from_slice(&MAGIC.to_le_bytes());
    let jne_disp = (loop_start as isize - (main_code.len() as isize + 2)) as i8;
    main_code.extend_from_slice(&[0x75, jne_disp as u8]);
    emit_acpi_soft_off_64(&mut main_code);
    write_ram(&machine, 0x10000, &main_code);

    setup_vcpu_long_mode64(
        machine.bsp(),
        0x10000,
        0x8000,
        0x1000,
        0x4000,
        0x5000,
        false,
    );

    // Inject NMI asynchronously from a separate host thread while the vCPU is
    // actively spinning in KVM_RUN (matching real bhyve/propolis usage where
    // external threads invoke `machine.inject_nmi()` / `vcpu.inject_nmi()`).
    // A watchdog rescues the vCPU via `barrier()` if `inject_nmi()` blocks on
    // Linux KVM's `vcpu->mutex` so the test fails cleanly instead of hanging.
    let nmi_returned = Arc::new(AtomicBool::new(false));
    let inject_blocked = Arc::new(AtomicBool::new(false));

    let bsp_nmi = machine.bsp().clone();
    let ready_inj = guest_ready.clone();
    let nmi_ret_inj = nmi_returned.clone();
    let injector = std::thread::spawn(move || {
        while !ready_inj.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Let the vCPU re-enter KVM_RUN and actively spin in long mode.
        std::thread::sleep(Duration::from_millis(10));
        bsp_nmi.inject_nmi().unwrap();
        nmi_ret_inj.store(true, Ordering::SeqCst);
        bsp_nmi.barrier().unwrap();
    });

    let bsp_wd = machine.bsp().clone();
    let ready_wd = guest_ready.clone();
    let nmi_ret_wd = nmi_returned.clone();
    let blocked_wd = inject_blocked.clone();
    let watchdog = std::thread::spawn(move || {
        while !ready_wd.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..30 {
            if nmi_ret_wd.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !nmi_ret_wd.load(Ordering::SeqCst) {
            blocked_wd.store(true, Ordering::SeqCst);
            let _ = bsp_wd.barrier();
        }
    });

    let mut entry = VmEntry::Run;
    for _ in 0..256 {
        if chipset.halted.load(Ordering::SeqCst) {
            break;
        }
        let exit = machine.bsp().run(&entry, false).unwrap();
        if matches!(exit.kind, VmExitKind::Bogus)
            && inject_blocked.load(Ordering::SeqCst)
            && !nmi_returned.load(Ordering::SeqCst)
        {
            // Yield vcpu->mutex so the blocked KVM_NMI thread can complete.
            while !nmi_returned.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        entry = machine.bsp().process_vmexit(&exit).unwrap_or_else(|| {
            panic!("unexpected exit in NMI test: {:?}", exit.kind)
        });
    }
    injector.join().unwrap();
    watchdog.join().unwrap();

    assert!(chipset.halted.load(Ordering::SeqCst), "guest powered off");
    assert_eq!(
        read_ram_u32(&machine, 0x20000),
        MAGIC,
        "NMI vector 2 handler must write sentinel"
    );
    assert_eq!(
        read_ram_u32(&machine, 0x20004),
        1,
        "NMI handler should execute exactly once"
    );
    assert!(
        !inject_blocked.load(Ordering::SeqCst),
        "vcpu.inject_nmi() deadlocked on vcpu->mutex while vCPU was executing \
         in KVM_RUN (KvmVcpu::inject_nmi bug)"
    );
}

// ============================================================================
// Test 3: Unmapped PIO (1/2/4B) and MMIO (1/2/4/8B) return all-1s; writes drop
// ============================================================================

#[test]
fn unmapped_pio_and_mmio_reads_return_all_ones_and_writes_dropped() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-unmapped", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .add_mmio_region(0xc000_0000, 0x2000_0000, "dev32")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);
    write_long_mode_tables(&machine, &[0xd000_0000]);

    let mut code = Vec::new();
    // rdi = 0x20000 (results), rsi = 0xd000_0000 (unmapped MMIO)
    code.extend_from_slice(&[0xbf, 0x00, 0x00, 0x02, 0x00]); // mov edi, 0x20000
    code.extend_from_slice(&[0xbe, 0x00, 0x00, 0x00, 0xd0]); // mov esi, 0xd0000000

    // Unmapped PIO writes (1B @ 0x2e8, 2B @ 0x550, 4B @ 0x554)
    code.extend_from_slice(&[
        0x66, 0xba, 0xe8, 0x02, // mov dx, 0x2e8
        0xb0, 0x5a, // mov al, 0x5a
        0xee, // out dx, al
        0x66, 0xba, 0x50, 0x05, // mov dx, 0x550
        0x66, 0xb8, 0x34, 0x12, // mov ax, 0x1234
        0x66, 0xef, // out dx, ax
        0x66, 0xba, 0x54, 0x05, // mov dx, 0x554
        0xb8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
        0xef, // out dx, eax
    ]);

    // Unmapped PIO reads:
    //   1B @ 0x2e8 -> [0x20000]
    //   2B @ 0x550 -> [0x20004]
    //   4B @ 0x550 -> [0x20008]
    code.extend_from_slice(&[
        0x31, 0xc0, // xor eax, eax
        0x66, 0xba, 0xe8, 0x02, // mov dx, 0x2e8
        0xec, // in al, dx
        0x89, 0x07, // mov [rdi], eax
        0x31, 0xc0, // xor eax, eax
        0x66, 0xba, 0x50, 0x05, // mov dx, 0x550
        0x66, 0xed, // in ax, dx
        0x89, 0x47, 0x04, // mov [rdi+4], eax
        0x31, 0xc0, // xor eax, eax
        0xed, // in eax, dx
        0x89, 0x47, 0x08, // mov [rdi+8], eax
    ]);

    // Unmapped MMIO writes (1B, 2B, 4B, 8B @ 0xd000_0000)
    code.extend_from_slice(&[
        0x48, 0xb8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, // mov rax, imm64
        0x88, 0x06, // mov [rsi], al
        0x66, 0x89, 0x06, // mov [rsi], ax
        0x89, 0x06, // mov [rsi], eax
        0x48, 0x89, 0x06, // mov [rsi], rax
    ]);

    // Unmapped MMIO reads (1B, 2B, 4B, 8B @ 0xd000_0000):
    //   1B -> [0x20010] (u64)
    //   2B -> [0x20018] (u64)
    //   4B -> [0x20020] (u64)
    //   8B -> [0x20028] (u64)
    code.extend_from_slice(&[
        0x31, 0xc0, // xor eax, eax
        0x8a, 0x06, // mov al, [rsi]
        0x48, 0x89, 0x47, 0x10, // mov [rdi+0x10], rax
        0x31, 0xc0, // xor eax, eax
        0x66, 0x8b, 0x06, // mov ax, [rsi]
        0x48, 0x89, 0x47, 0x18, // mov [rdi+0x18], rax
        0x31, 0xc0, // xor eax, eax
        0x8b, 0x06, // mov eax, [rsi]
        0x48, 0x89, 0x47, 0x20, // mov [rdi+0x20], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0x8b, 0x06, // mov rax, [rsi]
        0x48, 0x89, 0x47, 0x28, // mov [rdi+0x28], rax
    ]);

    emit_acpi_soft_off_64(&mut code);
    write_ram(&machine, 0x10000, &code);

    setup_vcpu_long_mode64(
        machine.bsp(),
        0x10000,
        0x8000,
        0x1000,
        0x4000,
        0x5000,
        false,
    );
    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    assert_eq!(read_ram_u32(&machine, 0x20000), 0x0000_00ff, "unmapped 1B PIO");
    assert_eq!(read_ram_u32(&machine, 0x20004), 0x0000_ffff, "unmapped 2B PIO");
    assert_eq!(read_ram_u32(&machine, 0x20008), 0xffff_ffff, "unmapped 4B PIO");
    assert_eq!(
        read_ram_u64(&machine, 0x20010),
        0x0000_0000_0000_00ff,
        "unmapped 1B MMIO"
    );
    assert_eq!(
        read_ram_u64(&machine, 0x20018),
        0x0000_0000_0000_ffff,
        "unmapped 2B MMIO"
    );
    assert_eq!(
        read_ram_u64(&machine, 0x20020),
        0x0000_0000_ffff_ffff,
        "unmapped 4B MMIO"
    );
    assert_eq!(
        read_ram_u64(&machine, 0x20028),
        0xffff_ffff_ffff_ffff,
        "unmapped 8B MMIO"
    );
}

// ============================================================================
// Test 4: ROM write protection prevents guest modification of bootrom
// ============================================================================

#[test]
fn rom_write_protection_prevents_guest_modification() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-rom-ro", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    const PATTERN_E000: u32 = 0x1122_3344;
    const PATTERN_F000: u32 = 0xCAFE_BABE;
    write_rom(&machine, 0xe000, &PATTERN_E000.to_le_bytes());
    write_rom(&machine, 0xf000, &PATTERN_F000.to_le_bytes());

    // Flat 32-bit guest reads [0xffff_e000] and [0xffff_f000], attempts 1/2/4B
    // writes to both ROM pages, then reads them back again.
    let mut code = Vec::new();
    code.extend_from_slice(&[
        0xbf, 0x00, 0x00, 0x02, 0x00, // mov edi, 0x20000
        0xbe, 0x00, 0xe0, 0xff, 0xff, // mov esi, 0xffffe000
        0xbb, 0x00, 0xf0, 0xff, 0xff, // mov ebx, 0xfffff000
        // Initial reads
        0x8b, 0x06, // mov eax, [esi]
        0x89, 0x07, // mov [edi], eax
        0x8b, 0x03, // mov eax, [ebx]
        0x89, 0x47, 0x04, // mov [edi+4], eax
        // Attempted writes to ROM (4B, 2B, 1B)
        0xc7, 0x06, 0xef, 0xbe, 0xad, 0xde, // mov dword [esi], 0xdeadbeef
        0x66, 0xc7, 0x06, 0x00, 0x00, // mov word [esi], 0x0000
        0xc6, 0x06, 0xff, // mov byte [esi], 0xff
        0xc7, 0x03, 0x0d, 0xf0, 0xfe, 0xca, // mov dword [ebx], 0xcafef00d
        0xc6, 0x03, 0x00, // mov byte [ebx], 0x00
        // Post-write reads
        0x8b, 0x06, // mov eax, [esi]
        0x89, 0x47, 0x08, // mov [edi+8], eax
        0x8b, 0x03, // mov eax, [ebx]
        0x89, 0x47, 0x0c, // mov [edi+0x0c], eax
    ]);
    emit_acpi_soft_off_32(&mut code);
    write_ram(&machine, 0x10000, &code);

    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);
    run_vcpu_until(machine.bsp(), 128, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    assert_eq!(read_ram_u32(&machine, 0x20000), PATTERN_E000);
    assert_eq!(read_ram_u32(&machine, 0x20004), PATTERN_F000);
    assert_eq!(
        read_ram_u32(&machine, 0x20008),
        PATTERN_E000,
        "guest readback of 0xffff_e000 must remain unchanged"
    );
    assert_eq!(
        read_ram_u32(&machine, 0x2000c),
        PATTERN_F000,
        "guest readback of 0xffff_f000 must remain unchanged"
    );

    assert_eq!(
        u32::from_le_bytes(read_rom(&machine, 0xe000, 4).try_into().unwrap()),
        PATTERN_E000,
        "host ROM backing bytes at 0xe000 must remain unchanged"
    );
    assert_eq!(
        u32::from_le_bytes(read_rom(&machine, 0xf000, 4).try_into().unwrap()),
        PATTERN_F000,
        "host ROM backing bytes at 0xf000 must remain unchanged"
    );
}

// ============================================================================
// Test 5: XSAVE/FPU/SSE (XMM0-15), GPRs (R8-R15), and MSRs across migration
// ============================================================================

#[test]
fn xsave_fpu_sse_gpr_and_msr_preserved_across_migration() {
    if !have_kvm() {
        return;
    }

    let src = Builder::new("kvm-conf-mig-xsave-src", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();
    let src_chipset = attach_chipset(&src);

    let ready_to_migrate = Arc::new(AtomicBool::new(false));
    let ready_pio = ready_to_migrate.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let _ = wo.read_u8();
            ready_pio.store(true, Ordering::SeqCst);
        }
    });
    src.bus_pio.register(0x301, 1, pio_fn).unwrap();

    write_long_mode_tables(&src, &[]);

    // Unique expected patterns:
    //   0x30000..0x30100: xmm0..xmm15 (16 x 16 bytes)
    //   0x30100..0x30140: r8..r15     (8 x 8 bytes)
    let mut expected_xmm = [[0u8; 16]; 16];
    for (i, slot) in expected_xmm.iter_mut().enumerate() {
        let lo = 0x1020_3040_5060_7000u64 | ((i as u64) << 40) | (i as u64);
        let hi =
            0xa0b0_c0d0_e0f0_0100u64 | ((i as u64) << 40) | ((i as u64) ^ 0xff);
        slot[0..8].copy_from_slice(&lo.to_le_bytes());
        slot[8..16].copy_from_slice(&hi.to_le_bytes());
        write_ram(&src, 0x30000 + (i as u64) * 16, slot);
    }

    let mut expected_gprs = [0u64; 8];
    for (i, slot) in expected_gprs.iter_mut().enumerate() {
        let val = 0x8090_a0b0_c0d0_e000u64
            | (((i as u64) + 8) << 48)
            | ((i as u64) * 0x11);
        *slot = val;
        write_ram(&src, 0x30100 + (i as u64) * 8, &val.to_le_bytes());
    }

    // MSRs to test (all canonical 64-bit / architecturally valid values):
    const MSR_STAR: u32 = 0xc000_0081;
    const MSR_LSTAR: u32 = 0xc000_0082;
    const MSR_SFMASK: u32 = 0xc000_0084;
    const MSR_FS_BASE: u32 = 0xc000_0100;
    const MSR_GS_BASE: u32 = 0xc000_0101;
    const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;

    let expected_msrs: [(u32, &str, u64); 6] = [
        (MSR_FS_BASE, "FS_BASE", 0x0000_7f00_1122_3344),
        (MSR_GS_BASE, "GS_BASE", 0x0000_7f00_5566_7788),
        (MSR_KERNEL_GS_BASE, "KERNEL_GS_BASE", 0xffff_8800_99aa_bbcc),
        (MSR_STAR, "STAR", 0x001b_0008_0000_0000),
        (MSR_LSTAR, "LSTAR", 0xffff_ffff_8100_4321),
        (MSR_SFMASK, "SFMASK", 0x0000_0000_0004_4700),
    ];

    // Build 64-bit guest at 0x10000:
    let mut code = Vec::new();
    // 1. Write all 6 MSRs
    for &(msr, _name, val) in &expected_msrs {
        emit_wrmsr64(&mut code, msr, val);
    }
    // 2. Load XMM0..XMM15 from [rsi + i*16] where rsi = 0x30000
    code.extend_from_slice(&[0xbe, 0x00, 0x00, 0x03, 0x00]); // mov esi, 0x30000
    for i in 0u8..16 {
        code.push(0xf3);
        if i >= 8 {
            code.push(0x44); // REX.R
        }
        code.extend_from_slice(&[0x0f, 0x6f, 0x86 | ((i & 7) << 3)]);
        code.extend_from_slice(&(i32::from(i) * 16).to_le_bytes());
    }
    // 3. Load R8..R15 from [rsi + 0x100 + i*8]
    for i in 0u8..8 {
        code.extend_from_slice(&[0x4c, 0x8b, 0x86 | (i << 3)]);
        code.extend_from_slice(&(0x100i32 + i32::from(i) * 8).to_le_bytes());
    }
    // 4. Signal host ready for migration via port 0x301, then spin until
    //    [0x20080] != 0 (using ZERO GPR/XMM/MSR clobbers!).
    code.extend_from_slice(&[
        0x66, 0xba, 0x01, 0x03, // mov dx, 0x301
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
    ]);
    let wait_loop = code.len();
    code.extend_from_slice(&[0xf3, 0x90]); // pause
    code.extend_from_slice(&[
        0x80, 0x3c, 0x25, 0x80, 0x00, 0x02, 0x00,
        0x00, // cmp byte [0x20080], 0
    ]);
    let je_disp = (wait_loop as isize - (code.len() as isize + 2)) as i8;
    code.extend_from_slice(&[0x74, je_disp as u8]); // je wait_loop

    // 5. Post-migration (on dst VM!): store R8..R15, XMM0..XMM15, and all 6
    //    MSRs to [0x31000..0x31170] and power off!
    code.extend_from_slice(&[0xbf, 0x00, 0x10, 0x03, 0x00]); // mov edi, 0x31000
    for i in 0u8..16 {
        code.push(0xf3);
        if i >= 8 {
            code.push(0x44); // REX.R
        }
        code.extend_from_slice(&[0x0f, 0x7f, 0x87 | ((i & 7) << 3)]);
        code.extend_from_slice(&(i32::from(i) * 16).to_le_bytes());
    }
    for i in 0u8..8 {
        code.extend_from_slice(&[0x4c, 0x89, 0x87 | (i << 3)]);
        code.extend_from_slice(&(0x100i32 + i32::from(i) * 8).to_le_bytes());
    }
    for (idx, &(msr, _name, _val)) in expected_msrs.iter().enumerate() {
        emit_rdmsr_store_rdi64(&mut code, msr, 0x140 + (idx as i32) * 8);
    }
    emit_acpi_soft_off_64(&mut code);
    write_ram(&src, 0x10000, &code);

    setup_vcpu_long_mode64(
        src.bsp(),
        0x10000,
        0x8000,
        0x1000,
        0x4000,
        0x5000,
        true,
    );

    // Run source until guest triggers PIO 0x301, then complete that PIO
    // instruction cleanly with `exit_when_consistent = true`.
    let mut entry = VmEntry::Run;
    for _ in 0..64 {
        let exit = src.bsp().run(&entry, false).unwrap();
        entry = src.bsp().process_vmexit(&exit).unwrap_or_else(|| {
            panic!("unexpected exit on src: {:?}", exit.kind)
        });
        if ready_to_migrate.load(Ordering::SeqCst) {
            let consistent = src.bsp().run(&entry, true).unwrap();
            assert!(
                consistent.kind.is_consistent(),
                "expected consistent exit after PIO fulfillment, got {:?}",
                consistent.kind
            );
            break;
        }
    }
    assert!(ready_to_migrate.load(Ordering::SeqCst));

    // Export full state from src
    src.hdl.pause().unwrap();
    let src_time = export_time_data(&src.hdl).unwrap();
    let src_devs: Vec<&dyn Lifecycle> = vec![
        src.bsp().as_ref(),
        src_chipset.hb.as_ref(),
        src_chipset.lpc.as_ref(),
        src_chipset.pm.as_ref(),
        src_chipset.hpet.as_ref(),
    ];
    let exported = export_devices(&src, &src_devs);

    // Create destination KVM VM, copy RAM, import full state
    let dst = Builder::new("kvm-conf-mig-xsave-dst", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();
    let dst_chipset = attach_chipset(&dst);
    dst.bsp().activate().unwrap();
    dst.bsp().set_cpuid(CpuidSet::new(CpuidVendor::Amd)).unwrap();
    dst.bsp().set_default_capabs().unwrap();

    dst.hdl.pause().unwrap();
    copy_ram(&src, &dst, 0, 0x40000);
    import_time_data(&dst.hdl, src_time).unwrap();
    let dst_devs: Vec<&dyn Lifecycle> = vec![
        dst.bsp().as_ref(),
        dst_chipset.hb.as_ref(),
        dst_chipset.lpc.as_ref(),
        dst_chipset.pm.as_ref(),
        dst_chipset.hpet.as_ref(),
    ];
    import_devices(&dst, &dst_devs, &exported);

    // Release spin-wait gate on destination and resume!
    write_ram(&dst, 0x20080, &[1]);
    dst.hdl.resume().unwrap();

    run_vcpu_until(dst.bsp(), 128, || {
        dst_chipset.halted.load(Ordering::SeqCst)
    });
    assert!(
        dst_chipset.halted.load(Ordering::SeqCst),
        "migrated guest must complete verification and power off"
    );

    for (i, expected) in expected_xmm.iter().enumerate() {
        let actual = read_ram(&dst, 0x31000 + (i as u64) * 16, 16);
        assert_eq!(
            actual.as_slice(),
            expected.as_slice(),
            "xmm{i} mismatch after migration"
        );
    }
    for (i, &expected) in expected_gprs.iter().enumerate() {
        let actual = read_ram_u64(&dst, 0x31100 + (i as u64) * 8);
        assert_eq!(
            actual,
            expected,
            "r{} mismatch after migration: got {actual:#018x}, want {expected:#018x}",
            i + 8
        );
    }
    for (idx, &(_msr, name, expected)) in expected_msrs.iter().enumerate() {
        let actual = read_ram_u64(&dst, 0x31140 + (idx as u64) * 8);
        assert_eq!(
            actual, expected,
            "MSR {name} mismatch after migration: got {actual:#018x}, want {expected:#018x}"
        );
    }
}

// ============================================================================
// Test 6: x2APIC self-IPI + host lapic_msi (standard xAPIC and x2APIC style)
// ============================================================================

#[test]
fn x2apic_self_ipi_and_lapic_msi_delivery() {
    if !have_kvm() {
        return;
    }

    // Use sparse vCPU IDs [0, 256] when supported so we can verify both
    // standard 8-bit MSI (to APIC ID 0) AND x2APIC extended-ID MSI (to APIC ID
    // 256 via both 15-bit extended dest ID in addr_lo[11:5] and addr_hi!).
    let probe = Builder::new("kvm-conf-x2apic-probe", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .finalize()
        .unwrap();
    let max_vcpus = probe.hdl.max_vcpus().unwrap();
    drop(probe);
    let ap_id: u16 = if max_vcpus > 256 { 256 } else { 1 };

    let machine = Builder::new("kvm-conf-x2apic", CreateOpts::default())
        .unwrap()
        .vcpu_ids([0, ap_id])
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    let msi_hdl = machine.hdl.clone();
    let msi_ext_err = Arc::new(Mutex::new(None::<std::io::Error>));
    let msi_ext_err_pio = msi_ext_err.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            match wo.read_u8() {
                // BSP ready for standard MSI vector 0x42 to APIC ID 0
                1 => {
                    msi_hdl.lapic_msi(0xfee0_0000, 0x42).unwrap();
                }
                // AP ready for x2APIC-style MSI vectors 0x44 (ext) and 0x43 (64-bit)
                2 => {
                    let dest_lo = u64::from(ap_id & 0xff) << 12;
                    let dest_hi = u64::from(ap_id >> 8);
                    // 15-bit Hyper-V/Intel extended dest ID in addr_lo[11:5]
                    // (Higher vector 0x44 so if both succeed, 0x44 is delivered
                    // before 0x43 and waiting for 0x43 guarantees both ran.)
                    let addr_ext =
                        0xfee0_0000 | dest_lo | ((dest_hi & 0x7f) << 5);
                    if let Err(e) = msi_hdl.lapic_msi(addr_ext, 0x44) {
                        *msi_ext_err_pio.lock().unwrap() = Some(e);
                    }
                    // 64-bit x2APIC-style MSI with upper dest bits in addr_hi[31:8]
                    let addr_64 =
                        ((dest_hi << 8) << 32) | 0xfee0_0000 | dest_lo;
                    msi_hdl.lapic_msi(addr_64, 0x43).unwrap();
                }
                _ => {}
            }
        }
    });
    machine.bus_pio.register(0x302, 1, pio_fn).unwrap();

    write_long_mode_tables(&machine, &[]);

    // Helper: emit a 64-bit x2APIC interrupt handler that saves registers,
    // writes `vector` to `vec_gpa`, increments `cnt_gpa`, writes 0 to x2APIC
    // EOI MSR (0x80b), restores registers, and executes `iretq`.
    let build_x2apic_isr =
        |vector: u32, vec_gpa: u32, cnt_gpa: u32| -> Vec<u8> {
            let mut isr = Vec::new();
            isr.extend_from_slice(&[0x50, 0x51, 0x52]); // push rax; push rcx; push rdx
                                                        // mov dword [vec_gpa], vector
            isr.extend_from_slice(&[0xc7, 0x04, 0x25]);
            isr.extend_from_slice(&vec_gpa.to_le_bytes());
            isr.extend_from_slice(&vector.to_le_bytes());
            // inc dword [cnt_gpa]
            isr.extend_from_slice(&[0xff, 0x04, 0x25]);
            isr.extend_from_slice(&cnt_gpa.to_le_bytes());
            // x2APIC EOI: wrmsr(0x80b, 0)
            emit_wrmsr64(&mut isr, 0x80b, 0);
            isr.extend_from_slice(&[0x5a, 0x59, 0x58]); // pop rdx; pop rcx; pop rax
            isr.extend_from_slice(&[0x48, 0xcf]); // iretq
            isr
        };

    write_ram(&machine, 0x11000, &build_x2apic_isr(0x41, 0x20010, 0x20014));
    write_ram(&machine, 0x11100, &build_x2apic_isr(0x42, 0x20020, 0x20024));
    write_ram(&machine, 0x11200, &build_x2apic_isr(0x43, 0x20030, 0x20034));
    write_ram(&machine, 0x11300, &build_x2apic_isr(0x44, 0x20040, 0x20044));

    install_idt64_gate(&machine, 0x5000, 0x41, 0x11000);
    install_idt64_gate(&machine, 0x5000, 0x42, 0x11100);
    install_idt64_gate(&machine, 0x5000, 0x43, 0x11200);
    install_idt64_gate(&machine, 0x5000, 0x44, 0x11300);

    // Emit sequence to enable x2APIC (`IA32_APIC_BASE` |= (1<<10)|(1<<11)) and
    // SVR (`0x80f` = 0x1ff), then store ID (`0x802`) and VER (`0x803`) to
    // `id_gpa` and `ver_gpa`.
    let emit_enable_x2apic = |code: &mut Vec<u8>, id_gpa: u32, ver_gpa: u32| {
        // rdmsr 0x1b; or eax, 0xc00; wrmsr
        code.extend_from_slice(&[
            0xb9, 0x1b, 0x00, 0x00, 0x00, // mov ecx, 0x1b
            0x0f, 0x32, // rdmsr
            0x0d, 0x00, 0x0c, 0x00, 0x00, // or eax, 0xc00 (EXTD | EN)
            0x0f, 0x30, // wrmsr
        ]);
        // x2APIC SVR (0x80f) = 0x1ff
        emit_wrmsr64(code, 0x80f, 0x1ff);
        // rdmsr 0x802 (x2APIC ID) -> [id_gpa]
        code.extend_from_slice(&[0xb9, 0x02, 0x08, 0x00, 0x00, 0x0f, 0x32]);
        code.extend_from_slice(&[0x89, 0x04, 0x25]);
        code.extend_from_slice(&id_gpa.to_le_bytes());
        // rdmsr 0x803 (x2APIC Version) -> [ver_gpa]
        code.extend_from_slice(&[0xb9, 0x03, 0x08, 0x00, 0x00, 0x0f, 0x32]);
        code.extend_from_slice(&[0x89, 0x04, 0x25]);
        code.extend_from_slice(&ver_gpa.to_le_bytes());
    };

    // Helper: emit spin loop waiting until `dword [gpa] == expected`.
    let emit_wait_u32 = |code: &mut Vec<u8>, gpa: u32, expected: u32| {
        let lp = code.len();
        code.extend_from_slice(&[0xf3, 0x90]); // pause
        code.extend_from_slice(&[0x81, 0x3c, 0x25]);
        code.extend_from_slice(&gpa.to_le_bytes());
        code.extend_from_slice(&expected.to_le_bytes());
        let disp = (lp as isize - (code.len() as isize + 2)) as i8;
        code.extend_from_slice(&[0x75, disp as u8]);
    };

    // BSP 64-bit code at 0x10000:
    let mut bsp_code = Vec::new();
    emit_enable_x2apic(&mut bsp_code, 0x20000, 0x20004);
    bsp_code.push(0xfb); // sti
                         // Send self-IPI vector 0x41 via x2APIC ICR MSR 0x830 (dest=0 in EDX, vec=0x41 in EAX)
    emit_wrmsr64(&mut bsp_code, 0x830, 0x0000_0000_0000_0041);
    emit_wait_u32(&mut bsp_code, 0x20010, 0x41);
    // Request host standard MSI vector 0x42 to BSP
    bsp_code.extend_from_slice(&[
        0x66, 0xba, 0x02, 0x03, // mov dx, 0x302
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
    ]);
    emit_wait_u32(&mut bsp_code, 0x20020, 0x42);
    // Wait until AP has received x2APIC MSI (0x43; higher-priority 0x44 runs first if sent)
    emit_wait_u32(&mut bsp_code, 0x20030, 0x43);
    emit_acpi_soft_off_64(&mut bsp_code);
    write_ram(&machine, 0x10000, &bsp_code);

    // AP 64-bit code at 0x12000:
    let mut ap_code = Vec::new();
    emit_enable_x2apic(&mut ap_code, 0x20008, 0x2000c);
    ap_code.push(0xfb); // sti
                        // Signal host to deliver x2APIC-style MSIs (vectors 0x44 and 0x43) to AP
    ap_code.extend_from_slice(&[
        0x66, 0xba, 0x02, 0x03, // mov dx, 0x302
        0xb0, 0x02, // mov al, 2
        0xee, // out dx, al
    ]);
    emit_wait_u32(&mut ap_code, 0x20030, 0x43);
    ap_code.extend_from_slice(&[0xfa, 0xf4]); // cli; hlt
    write_ram(&machine, 0x12000, &ap_code);

    let vcpus: Vec<_> = machine.vcpus().into_iter().cloned().collect();
    setup_vcpu_long_mode64(
        &vcpus[0], 0x10000, 0x8000, 0x1000, 0x4000, 0x5000, false,
    );
    setup_vcpu_long_mode64(
        &vcpus[1], 0x12000, 0x9000, 0x1000, 0x4000, 0x5000, false,
    );

    let ap = vcpus[1].clone();
    let halted_ap = chipset.halted.clone();
    let ap_thread = std::thread::spawn(move || {
        run_vcpu_until(&ap, 128, || halted_ap.load(Ordering::SeqCst));
    });

    run_vcpu_until(&vcpus[0], 256, || chipset.halted.load(Ordering::SeqCst));
    vcpus[1].barrier().unwrap();
    ap_thread.join().unwrap();

    assert!(chipset.halted.load(Ordering::SeqCst));
    assert_eq!(read_ram_u32(&machine, 0x20000), 0, "BSP x2APIC ID");
    assert!(
        (read_ram_u32(&machine, 0x20004) & 0xff) >= 0x10,
        "BSP x2APIC version must be valid"
    );
    assert_eq!(
        read_ram_u32(&machine, 0x20008),
        u32::from(ap_id),
        "AP x2APIC ID must match vCPU ID {ap_id}"
    );
    assert_eq!(read_ram_u32(&machine, 0x20010), 0x41, "self-IPI vector 0x41");
    assert_eq!(read_ram_u32(&machine, 0x20014), 1);
    assert_eq!(
        read_ram_u32(&machine, 0x20020),
        0x42,
        "standard MSI vector 0x42"
    );
    assert_eq!(read_ram_u32(&machine, 0x20024), 1);
    assert_eq!(
        read_ram_u32(&machine, 0x20030),
        0x43,
        "64-bit x2APIC MSI vector 0x43"
    );
    assert_eq!(read_ram_u32(&machine, 0x20034), 1);
    if let Some(err) = msi_ext_err.lock().unwrap().take() {
        panic!("15-bit extended-dest-ID lapic_msi failed (Propolis KvmVm::lapic_msi bug): {err}");
    }
    assert_eq!(
        read_ram_u32(&machine, 0x20040),
        0x44,
        "extended-dest-ID MSI vector 0x44"
    );
    assert_eq!(read_ram_u32(&machine, 0x20044), 1);
}

// ============================================================================
// Test 7: REP PIO all widths (1/2/4B) & both directions (CLD/DF=0, STD/DF=1)
// ============================================================================

#[test]
fn rep_pio_all_widths_and_both_directions() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-rep-pio", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    struct TestPio {
        out_log: Vec<(u8, u32)>,
        in_queue: VecDeque<(u8, u32)>,
    }

    let in_b_fwd: [u8; 8] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
    let in_b_rev: [u8; 8] = [0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8];
    let in_w_fwd: [u16; 4] = [0xc101, 0xc202, 0xc303, 0xc404];
    let in_w_rev: [u16; 4] = [0xd101, 0xd202, 0xd303, 0xd404];
    let in_d_fwd: [u32; 4] =
        [0xe100_0001, 0xe200_0002, 0xe300_0003, 0xe400_0004];
    let in_d_rev: [u32; 4] =
        [0xf100_0001, 0xf200_0002, 0xf300_0003, 0xf400_0004];

    let mut in_queue = VecDeque::new();
    for &v in &in_b_fwd {
        in_queue.push_back((1, u32::from(v)));
    }
    for &v in &in_b_rev {
        in_queue.push_back((1, u32::from(v)));
    }
    for &v in &in_w_fwd {
        in_queue.push_back((2, u32::from(v)));
    }
    for &v in &in_w_rev {
        in_queue.push_back((2, u32::from(v)));
    }
    for &v in &in_d_fwd {
        in_queue.push_back((4, v));
    }
    for &v in &in_d_rev {
        in_queue.push_back((4, v));
    }

    let state = Arc::new(Mutex::new(TestPio { out_log: Vec::new(), in_queue }));
    let state_pio = state.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        let mut st = state_pio.lock().unwrap();
        match rwo {
            RWOp::Write(wo) => {
                let len = wo.len() as u8;
                let val = match len {
                    1 => u32::from(wo.read_u8()),
                    2 => u32::from(wo.read_u16()),
                    4 => wo.read_u32(),
                    _ => panic!("unexpected PIO write width {len}"),
                };
                st.out_log.push((len, val));
            }
            RWOp::Read(ro) => {
                let len = ro.len() as u8;
                let (exp_len, val) =
                    st.in_queue.pop_front().expect("in_queue underflow");
                assert_eq!(len, exp_len, "PIO read width mismatch");
                match len {
                    1 => ro.write_u8(val as u8),
                    2 => ro.write_u16(val as u16),
                    4 => ro.write_u32(val),
                    _ => panic!("unexpected PIO read width {len}"),
                }
            }
        }
    });
    machine.bus_pio.register(0x400, 4, pio_fn).unwrap();

    // Populate source buffers in guest RAM for REP OUTS*:
    let out_b: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let out_w: [u16; 4] = [0x1001, 0x2002, 0x3003, 0x4004];
    let out_d: [u32; 4] = [0x1111_0001, 0x2222_0002, 0x3333_0003, 0x4444_0004];
    write_ram(&machine, 0x30000, &out_b);
    for (i, &w) in out_w.iter().enumerate() {
        write_ram(&machine, 0x30010 + (i as u64) * 2, &w.to_le_bytes());
    }
    for (i, &d) in out_d.iter().enumerate() {
        write_ram(&machine, 0x30020 + (i as u64) * 4, &d.to_le_bytes());
    }

    // 32-bit flat protected-mode guest executing all 12 REP PIO ops, recording
    // (final ECX, final ESI/EDI) into [0x20000 + op_idx * 8].
    let mut code = Vec::new();
    // mov ebx, 0x20000 (results cursor); mov edx, 0x400 (test port)
    code.extend_from_slice(&[0xbb, 0x00, 0x00, 0x02, 0x00]);
    code.extend_from_slice(&[0xba, 0x00, 0x04, 0x00, 0x00]);

    let emit_rep_out = |c: &mut Vec<u8>,
                        df_rev: bool,
                        esi: u32,
                        cnt: u32,
                        op: &[u8],
                        idx: i32| {
        c.push(if df_rev { 0xfd } else { 0xfc }); // std / cld
        c.push(0xbe); // mov esi, imm32
        c.extend_from_slice(&esi.to_le_bytes());
        c.push(0xb9); // mov ecx, imm32
        c.extend_from_slice(&cnt.to_le_bytes());
        c.extend_from_slice(op);
        // mov [ebx + idx*8], ecx; mov [ebx + idx*8 + 4], esi
        c.extend_from_slice(&[0x89, 0x8b]);
        c.extend_from_slice(&(idx * 8).to_le_bytes());
        c.extend_from_slice(&[0x89, 0xb3]);
        c.extend_from_slice(&(idx * 8 + 4).to_le_bytes());
    };

    let emit_rep_in = |c: &mut Vec<u8>,
                       df_rev: bool,
                       edi: u32,
                       cnt: u32,
                       op: &[u8],
                       idx: i32| {
        c.push(if df_rev { 0xfd } else { 0xfc }); // std / cld
        c.push(0xbf); // mov edi, imm32
        c.extend_from_slice(&edi.to_le_bytes());
        c.push(0xb9); // mov ecx, imm32
        c.extend_from_slice(&cnt.to_le_bytes());
        c.extend_from_slice(op);
        // mov [ebx + idx*8], ecx; mov [ebx + idx*8 + 4], edi
        c.extend_from_slice(&[0x89, 0x8b]);
        c.extend_from_slice(&(idx * 8).to_le_bytes());
        c.extend_from_slice(&[0x89, 0xbb]);
        c.extend_from_slice(&(idx * 8 + 4).to_le_bytes());
    };

    // 6 REP OUTS tests
    emit_rep_out(&mut code, false, 0x30000, 8, &[0xf3, 0x6e], 0); // cld; rep outsb
    emit_rep_out(&mut code, true, 0x30007, 8, &[0xf3, 0x6e], 1); // std; rep outsb
    emit_rep_out(&mut code, false, 0x30010, 4, &[0xf3, 0x66, 0x6f], 2); // cld; rep outsw
    emit_rep_out(&mut code, true, 0x30016, 4, &[0xf3, 0x66, 0x6f], 3); // std; rep outsw
    emit_rep_out(&mut code, false, 0x30020, 4, &[0xf3, 0x6f], 4); // cld; rep outsd
    emit_rep_out(&mut code, true, 0x3002c, 4, &[0xf3, 0x6f], 5); // std; rep outsd

    // 6 REP INS tests
    emit_rep_in(&mut code, false, 0x31000, 8, &[0xf3, 0x6c], 6); // cld; rep insb
    emit_rep_in(&mut code, true, 0x31017, 8, &[0xf3, 0x6c], 7); // std; rep insb
    emit_rep_in(&mut code, false, 0x31020, 4, &[0xf3, 0x66, 0x6d], 8); // cld; rep insw
    emit_rep_in(&mut code, true, 0x31036, 4, &[0xf3, 0x66, 0x6d], 9); // std; rep insw
    emit_rep_in(&mut code, false, 0x31040, 4, &[0xf3, 0x6d], 10); // cld; rep insd
    emit_rep_in(&mut code, true, 0x3106c, 4, &[0xf3, 0x6d], 11); // std; rep insd

    code.push(0xfc); // cld
    emit_acpi_soft_off_32(&mut code);
    write_ram(&machine, 0x10000, &code);

    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);
    run_vcpu_until(machine.bsp(), 512, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    // Verify all 12 final ECX == 0 and exact final ESI/EDI values
    let expected_ptrs: [(&str, u32); 12] = [
        ("cld rep outsb", 0x30008),
        ("std rep outsb", 0x2ffff),
        ("cld rep outsw", 0x30018),
        ("std rep outsw", 0x3000e),
        ("cld rep outsd", 0x30030),
        ("std rep outsd", 0x3001c),
        ("cld rep insb", 0x31008),
        ("std rep insb", 0x3100f),
        ("cld rep insw", 0x31028),
        ("std rep insw", 0x3102e),
        ("cld rep insd", 0x31050),
        ("std rep insd", 0x3105c),
    ];
    for (idx, &(label, exp_ptr)) in expected_ptrs.iter().enumerate() {
        let ecx = read_ram_u32(&machine, 0x20000 + (idx as u64) * 8);
        let ptr = read_ram_u32(&machine, 0x20000 + (idx as u64) * 8 + 4);
        assert_eq!(ecx, 0, "{label}: final ECX must be 0");
        assert_eq!(
            ptr, exp_ptr,
            "{label}: final ESI/EDI mismatch (got {ptr:#x}, want {exp_ptr:#x})"
        );
    }

    // Verify exact ordering of all REP OUTS* elements received by device
    let mut expected_out = Vec::new();
    for &b in &out_b {
        expected_out.push((1u8, u32::from(b)));
    }
    for &b in out_b.iter().rev() {
        expected_out.push((1u8, u32::from(b)));
    }
    for &w in &out_w {
        expected_out.push((2u8, u32::from(w)));
    }
    for &w in out_w.iter().rev() {
        expected_out.push((2u8, u32::from(w)));
    }
    for &d in &out_d {
        expected_out.push((4u8, d));
    }
    for &d in out_d.iter().rev() {
        expected_out.push((4u8, d));
    }
    let st = state.lock().unwrap();
    assert_eq!(st.out_log, expected_out, "REP OUTS* ordering/widths mismatch");
    assert!(st.in_queue.is_empty(), "all REP INS* values must be consumed");

    // Verify exact guest RAM buffers written by all 6 REP INS* instructions
    assert_eq!(read_ram(&machine, 0x31000, 8), in_b_fwd, "cld rep insb");
    let exp_b_rev: Vec<u8> = in_b_rev.iter().copied().rev().collect();
    assert_eq!(read_ram(&machine, 0x31010, 8), exp_b_rev, "std rep insb");

    let exp_w_fwd: Vec<u8> =
        in_w_fwd.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(read_ram(&machine, 0x31020, 8), exp_w_fwd, "cld rep insw");
    let exp_w_rev: Vec<u8> =
        in_w_rev.iter().rev().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(read_ram(&machine, 0x31030, 8), exp_w_rev, "std rep insw");

    let exp_d_fwd: Vec<u8> =
        in_d_fwd.iter().flat_map(|d| d.to_le_bytes()).collect();
    assert_eq!(read_ram(&machine, 0x31040, 16), exp_d_fwd, "cld rep insd");
    let exp_d_rev: Vec<u8> =
        in_d_rev.iter().rev().flat_map(|d| d.to_le_bytes()).collect();
    assert_eq!(read_ram(&machine, 0x31060, 16), exp_d_rev, "std rep insd");
}

// ============================================================================
// Test 8: Dirty page tracking and selective re-dirty roundtrip
// ============================================================================

#[test]
fn dirty_page_tracking_and_redirty_roundtrip() {
    if !have_kvm() {
        return;
    }

    let opts = CreateOpts { track_dirty: true, ..Default::default() };
    let machine = Builder::new("kvm-conf-dirty", opts)
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    let phase1_done = Arc::new(AtomicBool::new(false));
    let phase1_pio = phase1_done.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let _ = wo.read_u8();
            phase1_pio.store(true, Ordering::SeqCst);
        }
    });
    machine.bus_pio.register(0x307, 1, pio_fn).unwrap();

    // Phase 1: touch code page (0x10000) and read-only page (0x18000), then
    // signal host via port 0x307 so host flushes initial-fault dirty bits.
    // Phase 2: read [0x18000] again (must NOT dirty it!) and write ONLY to
    // 0x20000, 0x25000, and 0x30000 (no stack accesses!).
    let mut code = Vec::new();
    code.extend_from_slice(&[
        0xa1, 0x00, 0x80, 0x01, 0x00, // mov eax, [0x18000]
        0xba, 0x07, 0x03, 0x00, 0x00, // mov edx, 0x307
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
        // Phase 2:
        0xa1, 0x00, 0x80, 0x01, 0x00, // mov eax, [0x18000] (read-only!)
        0xb8, 0x11, 0x22, 0x33, 0x44, // mov eax, 0x44332211
        0xa3, 0x00, 0x00, 0x02, 0x00, // mov [0x20000], eax
        0xa3, 0x00, 0x50, 0x02, 0x00, // mov [0x25000], eax
        0xa3, 0x00, 0x00, 0x03, 0x00, // mov [0x30000], eax
    ]);
    emit_acpi_soft_off_32(&mut code);
    write_ram(&machine, 0x10000, &code);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    // Run phase 1 so code/read-only pages are faulted into NPT/EPT, then clear
    // the dirty bitmap before phase 2 performs the targeted guest writes.
    let mut entry = VmEntry::Run;
    for _ in 0..32 {
        let exit = machine.bsp().run(&entry, false).unwrap();
        entry = machine.bsp().process_vmexit(&exit).unwrap();
        if phase1_done.load(Ordering::SeqCst) {
            let consistent = machine.bsp().run(&entry, true).unwrap();
            assert!(consistent.kind.is_consistent());
            break;
        }
    }
    assert!(phase1_done.load(Ordering::SeqCst));

    let nbytes = (LOWMEM_SIZE / PAGE_SIZE) / 8;
    let mut bitmap = vec![0u8; nbytes];
    machine.hdl.track_dirty_pages(0, &mut bitmap).unwrap();

    run_vcpu_until(machine.bsp(), 64, || chipset.halted.load(Ordering::SeqCst));
    assert!(chipset.halted.load(Ordering::SeqCst));

    // First query: exact non-contiguous pages 0x20, 0x25, 0x30 must be dirty.
    machine.hdl.track_dirty_pages(0, &mut bitmap).unwrap();
    assert_eq!(
        dirty_pfns(&bitmap),
        vec![0x20, 0x25, 0x30],
        "expected only PFNs 0x20, 0x25, 0x30 dirty"
    );

    // Second query: must report zero dirty pages.
    let mut bitmap2 = vec![0u8; nbytes];
    machine.hdl.track_dirty_pages(0, &mut bitmap2).unwrap();
    assert!(
        dirty_pfns(&bitmap2).is_empty(),
        "second query must be clean, got {:?}",
        dirty_pfns(&bitmap2)
    );

    // Re-dirty ONLY 0x25000 (PFN 0x25) and 0x30000 (PFN 0x30), NOT 0x20000.
    let mut redirty = vec![0u8; nbytes];
    for pfn in [0x25usize, 0x30usize] {
        redirty[pfn / 8] |= 1 << (pfn % 8);
    }
    assert!(machine.hdl.can_npt_operate());
    machine.hdl.set_dirty_pages(0, &redirty).unwrap();

    let mut bitmap3 = vec![0u8; nbytes];
    machine.hdl.track_dirty_pages(0, &mut bitmap3).unwrap();
    assert_eq!(
        dirty_pfns(&bitmap3),
        vec![0x25, 0x30],
        "re-dirty roundtrip must report only PFNs 0x25 and 0x30"
    );

    // Partial-range sub-query check starting at GPA 0x20000 (32 pages = 4 bytes)
    machine.hdl.set_dirty_pages(0, &redirty).unwrap();
    let mut sub_bitmap = [0u8; 4];
    machine.hdl.track_dirty_pages(0x20000, &mut sub_bitmap).unwrap();
    assert_eq!(
        dirty_pfns(&sub_bitmap),
        vec![0x05, 0x10],
        "partial-range dirty query offset from 0x20000"
    );
}

// ============================================================================
// Test 9: Clock monotonicity, pause freeze, and time migration
// ============================================================================

#[test]
fn clock_monotonicity_pause_freeze_and_time_migration() {
    if !have_kvm() {
        return;
    }

    let src = Builder::new("kvm-conf-time-src", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();
    let src_chipset = attach_chipset(&src);
    // Start RTC at a known second boundary with seconds = 10 (BCD 0x10) so
    // advancing 1 second clearly increments RTC seconds from 0x10 -> 0x11+.
    src_chipset.lpc.rtc.set_time(Duration::from_secs(1_700_000_030)).unwrap();

    let stage = Arc::new(AtomicU32::new(0));
    let stage_pio = stage.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let v = wo.read_u8();
            stage_pio.store(u32::from(v), Ordering::SeqCst);
        }
    });
    src.bus_pio.register(0x303, 1, pio_fn).unwrap();

    // Guest sampling helper in 32-bit flat protected mode:
    // Each sample block at [edi + off] stores 16 bytes:
    //   +0:  u64 TSC (rdtsc)
    //   +8:  u32 PM Timer (in eax, 0xb008)
    //   +12: u32 HPET main counter low dword ([0xfed0_00f0])
    let emit_sample = |c: &mut Vec<u8>, off: i32| {
        // rdtsc -> [edi+off], [edi+off+4]
        c.extend_from_slice(&[0x0f, 0x31]); // rdtsc
        c.extend_from_slice(&[0x89, 0x87]);
        c.extend_from_slice(&off.to_le_bytes());
        c.extend_from_slice(&[0x89, 0x97]);
        c.extend_from_slice(&(off + 4).to_le_bytes());
        // PM timer (0xb008) -> [edi+off+8]
        c.extend_from_slice(&[0xba, 0x08, 0xb0, 0x00, 0x00, 0xed]);
        c.extend_from_slice(&[0x89, 0x87]);
        c.extend_from_slice(&(off + 8).to_le_bytes());
        // HPET counter ([0xfed0_00f0]) -> [edi+off+12]
        c.extend_from_slice(&[0x8b, 0x86, 0xf0, 0x00, 0x00, 0x00]);
        c.extend_from_slice(&[0x89, 0x87]);
        c.extend_from_slice(&(off + 12).to_le_bytes());
    };

    let emit_rtc_sec = |c: &mut Vec<u8>, off: i32| {
        // out 0x70, 0x00; in al, 0x71; movzx eax, al; mov [edi+off], eax
        c.extend_from_slice(&[
            0xb0, 0x00, 0xe6, 0x70, 0xe4, 0x71, 0x0f, 0xb6, 0xc0, 0x89, 0x87,
        ]);
        c.extend_from_slice(&off.to_le_bytes());
    };

    let emit_signal = |c: &mut Vec<u8>, code_byte: u8| {
        c.extend_from_slice(&[
            0xba, 0x03, 0x03, 0x00, 0x00, // mov edx, 0x303
            0xb0, code_byte, // mov al, code_byte
            0xee,      // out dx, al
        ]);
    };

    let mut code = Vec::new();
    // edi = 0x20000 (samples), esi = 0xfed0_0000 (HPET)
    code.extend_from_slice(&[0xbf, 0x00, 0x00, 0x02, 0x00]);
    code.extend_from_slice(&[0xbe, 0x00, 0x00, 0xd0, 0xfe]);
    // Enable HPET main counter: mov dword [esi+0x10], 1
    code.extend_from_slice(&[0xc7, 0x46, 0x10, 0x01, 0x00, 0x00, 0x00]);

    // Sample 0 (offset 0x00) + RTC sec 0 (offset 0x80)
    emit_sample(&mut code, 0x00);
    emit_rtc_sec(&mut code, 0x80);
    // Signal stage 1 -> host sleeps 1100ms while VM is running (not paused!)
    emit_signal(&mut code, 1);

    // Sample 1 (offset 0x10) + RTC sec 1 (offset 0x84)
    emit_sample(&mut code, 0x10);
    emit_rtc_sec(&mut code, 0x84);
    // Signal stage 2 -> host calls pause(), sleeps 150ms, calls resume()
    emit_signal(&mut code, 2);

    // Sample 2 (offset 0x20) right after resume (should NOT jump by 150ms!)
    emit_sample(&mut code, 0x20);
    // Signal stage 3 -> host migrates VM with adjust_time_data()!
    emit_signal(&mut code, 3);

    // Sample 3 (offset 0x30) on destination VM after migration!
    emit_sample(&mut code, 0x30);
    emit_acpi_soft_off_32(&mut code);
    write_ram(&src, 0x10000, &code);

    setup_vcpu_protected_mode32(src.bsp(), 0x10000);

    // Run until stage 1 (running sleep for RTC + monotonicity)
    let mut entry = VmEntry::Run;
    let step_until_stage = |vcpu: &Vcpu, entry: &mut VmEntry, target: u32| {
        for _ in 0..64 {
            let exit = vcpu.run(entry, false).unwrap();
            *entry = vcpu
                .process_vmexit(&exit)
                .unwrap_or_else(|| panic!("unexpected exit: {:?}", exit.kind));
            if stage.load(Ordering::SeqCst) >= target {
                let consistent = vcpu.run(entry, true).unwrap();
                assert!(consistent.kind.is_consistent());
                *entry = VmEntry::Run;
                return;
            }
        }
        panic!("never reached stage {target}");
    };

    step_until_stage(src.bsp(), &mut entry, 1);
    // Wait >1s while VM is running (unpaused) so RTC advances at least 1 sec.
    std::thread::sleep(Duration::from_millis(1100));

    // Advance to stage 2 (pre-pause sample taken)
    step_until_stage(src.bsp(), &mut entry, 2);

    // Pause VM, sleep 150ms, resume VM
    src.hdl.pause().unwrap();
    let pm_paused_start = {
        let s1_pm = read_ram_u32(&src, 0x20018);
        s1_pm
    };
    let hpet_paused_start = read_ram_u32(&src, 0x2001c);
    std::thread::sleep(Duration::from_millis(150));
    src.hdl.resume().unwrap();

    // Advance to stage 3 (post-resume sample taken)
    step_until_stage(src.bsp(), &mut entry, 3);

    let s0_tsc = read_ram_u64(&src, 0x20000);
    let s0_pm = read_ram_u32(&src, 0x20008);
    let s0_hpet = read_ram_u32(&src, 0x2000c);
    let rtc0 = read_ram_u32(&src, 0x20080);

    let s1_tsc = read_ram_u64(&src, 0x20010);
    let s1_pm = read_ram_u32(&src, 0x20018);
    let s1_hpet = read_ram_u32(&src, 0x2001c);
    let rtc1 = read_ram_u32(&src, 0x20084);

    let s2_tsc = read_ram_u64(&src, 0x20020);
    let s2_pm = read_ram_u32(&src, 0x20028);
    let s2_hpet = read_ram_u32(&src, 0x2002c);

    // 1. Verify monotonic forward progress while running
    assert!(s1_tsc > s0_tsc, "TSC must advance: {s0_tsc} -> {s1_tsc}");
    assert!(
        s1_pm.wrapping_sub(s0_pm) > 1_000_000,
        "PM timer should advance ~3.9M ticks in 1.1s, got {}",
        s1_pm.wrapping_sub(s0_pm)
    );
    assert!(
        s1_hpet.wrapping_sub(s0_hpet) > 5_000_000,
        "HPET should advance ~11M ticks in 1.1s, got {}",
        s1_hpet.wrapping_sub(s0_hpet)
    );
    assert_ne!(
        rtc1, rtc0,
        "RTC seconds must advance after 1.1s running: rtc0={rtc0:#x}, rtc1={rtc1:#x}"
    );

    // 2. Verify virtual clocks froze during 150ms pause!
    // 150ms would be ~537k PM timer ticks and ~1.5M HPET ticks.
    let pm_pause_delta = s2_pm.wrapping_sub(pm_paused_start);
    let hpet_pause_delta = s2_hpet.wrapping_sub(hpet_paused_start);
    assert!(
        pm_pause_delta < 250_000,
        "PM timer jumped during 150ms pause! delta={pm_pause_delta} ticks (~{}ms)",
        pm_pause_delta / 3580
    );
    assert!(
        hpet_pause_delta < 700_000,
        "HPET jumped during 150ms pause! delta={hpet_pause_delta} ticks (~{}ms)",
        hpet_pause_delta / 10_000
    );

    // 3. Export time + device state, sleep 25ms, adjust_time_data, import into
    //    fresh KVM VM, and verify monotonic continuation!
    src.hdl.pause().unwrap();
    let src_time = export_time_data(&src.hdl).unwrap();
    let src_devs: Vec<&dyn Lifecycle> = vec![
        src.bsp().as_ref(),
        src_chipset.hb.as_ref(),
        src_chipset.lpc.as_ref(),
        src_chipset.pm.as_ref(),
        src_chipset.hpet.as_ref(),
    ];
    let exported = export_devices(&src, &src_devs);

    std::thread::sleep(Duration::from_millis(25));

    let dst = Builder::new("kvm-conf-time-dst", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();
    let dst_chipset = attach_chipset(&dst);
    dst.bsp().activate().unwrap();
    dst.bsp().set_cpuid(CpuidSet::new(CpuidVendor::Amd)).unwrap();
    dst.bsp().set_default_capabs().unwrap();

    dst.hdl.pause().unwrap();
    let (dst_hrt, dst_wc) = host_time_snapshot(&dst.hdl).unwrap();
    let (adjusted_time, adjustments) =
        adjust_time_data(src_time, dst_hrt, dst_wc).unwrap();
    assert!(
        !adjustments.migrate_delta_negative,
        "migration delta should be non-negative"
    );
    import_time_data(&dst.hdl, adjusted_time).unwrap();
    copy_ram(&src, &dst, 0, 0x30000);
    let dst_devs: Vec<&dyn Lifecycle> = vec![
        dst.bsp().as_ref(),
        dst_chipset.hb.as_ref(),
        dst_chipset.lpc.as_ref(),
        dst_chipset.pm.as_ref(),
        dst_chipset.hpet.as_ref(),
    ];
    import_devices(&dst, &dst_devs, &exported);
    dst.hdl.resume().unwrap();

    run_vcpu_until(dst.bsp(), 128, || {
        dst_chipset.halted.load(Ordering::SeqCst)
    });
    assert!(dst_chipset.halted.load(Ordering::SeqCst));

    let s3_tsc = read_ram_u64(&dst, 0x20030);
    let s3_pm = read_ram_u32(&dst, 0x20038);
    let s3_hpet = read_ram_u32(&dst, 0x2003c);

    let pm_mig_delta = s3_pm.wrapping_sub(s2_pm);
    let hpet_mig_delta = s3_hpet.wrapping_sub(s2_hpet);

    assert!(
        s3_tsc >= s2_tsc,
        "TSC went backward across migration: pre={s2_tsc}, post={s3_tsc}"
    );
    assert!(
        pm_mig_delta < 0x8000_0000,
        "PM timer went backward across migration: pre={s2_pm}, post={s3_pm}"
    );
    assert!(
        pm_mig_delta < 1_800_000,
        "PM timer jumped excessively (~{}ms) during ~25ms migration",
        pm_mig_delta / 3580
    );
    assert!(
        hpet_mig_delta < 0x8000_0000,
        "HPET went backward across migration: pre={s2_hpet}, post={s3_hpet}"
    );
    assert!(
        hpet_mig_delta < 5_000_000,
        "HPET jumped excessively (+{hpet_mig_delta} ticks = ~{}ms, pre={s2_hpet}) \
         during ~25ms migration (KvmHpet::export double-counts elapsed ticks!)",
        hpet_mig_delta / 10_000
    );
}

// ============================================================================
// Test 10: Real PciNvme PCI discovery, Admin Identify, I/O Write/Flush/Read DMA
// ============================================================================

#[test]
fn nvme_pci_identify_write_and_read_dma() {
    if !have_kvm() {
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _rt_guard = rt.enter();

    let machine = Builder::new("kvm-conf-nvme", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .add_mmio_region(0xc000_0000, 0x2000_0000, "dev32")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    let backend = block::InMemoryBackend::create(
        vec![0u8; 64 * 1024],
        block::BackendOpts {
            block_size: Some(512),
            read_only: Some(false),
            skip_flush: Some(false),
        },
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();

    let serial: &[u8; 20] = b"PROPOLIS-NVME-000001";
    let nvme = PciNvme::create(serial, None, true, discard_log());
    block::attach(&nvme.block_attach, backend.attachment()).unwrap();

    let bdf = pci::Bdf::new(0, 5, 0).unwrap();
    chipset.hb.pci_attach(bdf, nvme.clone(), chipset.lpc.route_lintr(bdf));
    nvme.start().unwrap();
    rt.block_on(Backend::start(backend.as_ref())).unwrap();

    // Map 0..2 MiB RAM and 0xc000_0000..0xc020_0000 MMIO (NVMe BAR0)
    write_long_mode_tables(&machine, &[0xc000_0000]);

    // Pre-populate NVMe buffers and SQEs in guest RAM:
    //   0x40000: Admin SQ (16 entries x 64B)
    //   0x41000: Admin CQ (16 entries x 16B)
    //   0x42000: I/O SQ 1 (16 entries x 64B)
    //   0x43000: I/O CQ 1 (16 entries x 16B)
    //   0x44000: Identify Controller response (4096B)
    //   0x45000: Write sector buffer (512B)
    //   0x46000: Read sector buffer (512B, prefilled with 0xCC)
    const PAYLOAD: &[u8] = b"PROPOLIS-NVME-OK";
    write_ram(&machine, 0x45000, PAYLOAD);
    write_ram(&machine, 0x46000, &[0xcc; 512]);

    let write_sqe = |base: u64,
                     slot: u64,
                     opc: u8,
                     cid: u16,
                     nsid: u32,
                     prp1: u64,
                     cdw10: u32,
                     cdw11: u32,
                     cdw12: u32| {
        let mut sqe = [0u8; 64];
        let cdw0 = u32::from(opc) | (u32::from(cid) << 16);
        sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
        sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        sqe[48..52].copy_from_slice(&cdw12.to_le_bytes());
        write_ram(&machine, base + slot * 64, &sqe);
    };

    // Admin SQ[0]: Identify Controller (opc=0x06, CID=1, PRP1=0x44000, CNS=1)
    write_sqe(0x40000, 0, 0x06, 1, 0, 0x44000, 1, 0, 0);
    // Admin SQ[1]: Create I/O CQ 1 (opc=0x05, CID=2, PRP1=0x43000, QSIZE=15, QID=1, PC=1)
    write_sqe(0x40000, 1, 0x05, 2, 0, 0x43000, (15 << 16) | 1, 0x0001, 0);
    // Admin SQ[2]: Create I/O SQ 1 (opc=0x01, CID=3, PRP1=0x42000, QSIZE=15, QID=1, CQID=1, PC=1)
    write_sqe(
        0x40000,
        2,
        0x01,
        3,
        0,
        0x42000,
        (15 << 16) | 1,
        (1 << 16) | 0x0001,
        0,
    );

    // I/O SQ 1[0]: NVM Write (opc=0x01, CID=10, NSID=1, PRP1=0x45000, SLBA=0, NLB=0 [1 sector])
    write_sqe(0x42000, 0, 0x01, 10, 1, 0x45000, 0, 0, 0);
    // I/O SQ 1[1]: NVM Flush (opc=0x00, CID=11, NSID=1)
    write_sqe(0x42000, 1, 0x00, 11, 1, 0, 0, 0, 0);
    // I/O SQ 1[2]: NVM Read (opc=0x02, CID=12, NSID=1, PRP1=0x46000, SLBA=0, NLB=0 [1 sector])
    write_sqe(0x42000, 2, 0x02, 12, 1, 0x46000, 0, 0, 0);

    // 64-bit guest code at 0x10000:
    let mut code = Vec::new();
    // Scan PCI bus 0 devices 0..32 for class/subclass/progif == 0x010802
    // ebx = dev index (0..32), r8d = found dev addr base (0x8000_0000 | (dev << 11))
    code.extend_from_slice(&[
        0x31, 0xdb, // xor ebx, ebx
    ]);
    let scan_loop = code.len();
    code.extend_from_slice(&[
        // eax = 0x8000_0008 | (ebx << 11)
        0x89, 0xd8, // mov eax, ebx
        0xc1, 0xe0, 0x0b, // shl eax, 11
        0x0d, 0x08, 0x00, 0x00, 0x80, // or eax, 0x80000008
        0x66, 0xba, 0xf8, 0x0c, // mov dx, 0xcf8
        0xef, // out dx, eax
        0x66, 0xba, 0xfc, 0x0c, // mov dx, 0xcfc
        0xed, // in eax, dx
        0xc1, 0xe8, 0x08, // shr eax, 8
        0x3d, 0x02, 0x08, 0x01, 0x00, // cmp eax, 0x010802 (NVMe!)
        0x74, 0x07, // je found (+7)
        0xff, 0xc3, // inc ebx
        0x83, 0xfb, 0x20, // cmp ebx, 32
    ]);
    let jb_disp = (scan_loop as isize - (code.len() as isize + 2)) as i8;
    code.extend_from_slice(&[0x72, jb_disp as u8]); // jb scan_loop
                                                    // found: store dev index at [0x20000], read vendor/device ID at reg 0x00 -> [0x20004]
    code.extend_from_slice(&[
        0x89, 0x1c, 0x25, 0x00, 0x00, 0x02, 0x00, // mov [0x20000], ebx
        // r8d = 0x8000_0000 | (ebx << 11)
        0x41, 0x89, 0xd8, // mov r8d, ebx
        0x41, 0xc1, 0xe0, 0x0b, // shl r8d, 11
        0x41, 0x81, 0xc8, 0x00, 0x00, 0x00, 0x80, // or r8d, 0x80000000
        // Read reg 0x00 (vendor/device)
        0x44, 0x89, 0xc0, // mov eax, r8d
        0x66, 0xba, 0xf8, 0x0c, // mov dx, 0xcf8
        0xef, // out dx, eax
        0x66, 0xba, 0xfc, 0x0c, // mov dx, 0xcfc
        0xed, // in eax, dx
        0x89, 0x04, 0x25, 0x04, 0x00, 0x02, 0x00, // mov [0x20004], eax
    ]);

    // Helper: emit PCI config dword write to (r8d | reg_off) = val
    let emit_pci_cfg_w32 = |c: &mut Vec<u8>, reg_off: u8, val: u32| {
        c.extend_from_slice(&[0x44, 0x89, 0xc0]); // mov eax, r8d
        if reg_off != 0 {
            c.extend_from_slice(&[0x83, 0xc8, reg_off]); // or eax, reg_off
        }
        c.extend_from_slice(&[0x66, 0xba, 0xf8, 0x0c, 0xef]); // out 0xcf8, eax
        c.push(0xb8); // mov eax, val
        c.extend_from_slice(&val.to_le_bytes());
        c.extend_from_slice(&[0x66, 0xba, 0xfc, 0x0c, 0xef]); // out 0xcfc, eax
    };

    // Map BAR0 = 0xc000_0000, BAR1 = 0, PCI CMD = 0x06 (MEM_EN | BUSMSTR)
    emit_pci_cfg_w32(&mut code, 0x10, 0xc000_0000);
    emit_pci_cfg_w32(&mut code, 0x14, 0x0000_0000);
    emit_pci_cfg_w32(&mut code, 0x04, 0x0000_0006);

    // rsi = 0xc000_0000 (NVMe BAR0 MMIO)
    code.extend_from_slice(&[0xbe, 0x00, 0x00, 0x00, 0xc0]); // mov esi, 0xc0000000

    // Helper: write 32-bit MMIO [rsi + off] = val
    let emit_bar_w32 = |c: &mut Vec<u8>, off: i32, val: u32| {
        c.push(0xb8);
        c.extend_from_slice(&val.to_le_bytes());
        c.extend_from_slice(&[0x89, 0x86]);
        c.extend_from_slice(&off.to_le_bytes());
    };
    // Helper: write 64-bit MMIO [rsi + off] = val (low 32-bit zero-extended)
    let emit_bar_w64 = |c: &mut Vec<u8>, off: i32, val: u32| {
        c.push(0xb8); // mov eax, val (zero-extends to rax!)
        c.extend_from_slice(&val.to_le_bytes());
        c.extend_from_slice(&[0x48, 0x89, 0x86]); // mov [rsi + off], rax
        c.extend_from_slice(&off.to_le_bytes());
    };

    // Configure AQA (16/16), ASQ (0x40000), ACQ (0x41000), CC (EN|IOSQES=6|IOCQES=4)
    emit_bar_w32(&mut code, 0x24, 0x000f_000f);
    emit_bar_w64(&mut code, 0x28, 0x0004_0000);
    emit_bar_w64(&mut code, 0x30, 0x0004_1000);
    emit_bar_w32(&mut code, 0x14, 0x0046_0001);

    // Wait for CSTS.RDY ([rsi + 0x1c] & 1 != 0)
    let rdy_loop = code.len();
    code.extend_from_slice(&[
        0x8b, 0x46, 0x1c, // mov eax, [rsi+0x1c]
        0xa8, 0x01, // test al, 1
    ]);
    let jz_rdy = (rdy_loop as isize - (code.len() as isize + 2)) as i8;
    code.extend_from_slice(&[0x74, jz_rdy as u8]);

    // Helper: ring SQ doorbell (`sq_db_off`) = `tail`, wait until CQ entry at
    // `cq_base + slot*16` has phase bit (byte +14 bit 0) == 1, then ring CQ
    // head doorbell (`cq_db_off`) = `tail`.
    let emit_nvme_submit_and_wait =
        |c: &mut Vec<u8>,
         sq_db_off: i32,
         cq_db_off: i32,
         cq_base: u32,
         slot: u32| {
            let tail = slot + 1;
            emit_bar_w32(c, sq_db_off, tail);
            let cqe_phase_addr = cq_base + slot * 16 + 14;
            let lp = c.len();
            c.extend_from_slice(&[0xf3, 0x90]); // pause
            c.extend_from_slice(&[0xf6, 0x04, 0x25]); // test byte [abs32], 1
            c.extend_from_slice(&cqe_phase_addr.to_le_bytes());
            c.push(0x01);
            let jz_disp = (lp as isize - (c.len() as isize + 2)) as i8;
            c.extend_from_slice(&[0x74, jz_disp as u8]);
            emit_bar_w32(c, cq_db_off, tail);
        };

    // Execute Admin commands: Identify Controller, Create I/O CQ 1, Create I/O SQ 1
    emit_nvme_submit_and_wait(&mut code, 0x1000, 0x1004, 0x41000, 0);
    emit_nvme_submit_and_wait(&mut code, 0x1000, 0x1004, 0x41000, 1);
    emit_nvme_submit_and_wait(&mut code, 0x1000, 0x1004, 0x41000, 2);

    // Execute I/O commands: Write sector 0, Flush, Read sector 0
    emit_nvme_submit_and_wait(&mut code, 0x1008, 0x100c, 0x43000, 0);
    emit_nvme_submit_and_wait(&mut code, 0x1008, 0x100c, 0x43000, 1);
    emit_nvme_submit_and_wait(&mut code, 0x1008, 0x100c, 0x43000, 2);

    emit_acpi_soft_off_64(&mut code);
    write_ram(&machine, 0x10000, &code);

    setup_vcpu_long_mode64(
        machine.bsp(),
        0x10000,
        0x8000,
        0x1000,
        0x4000,
        0x5000,
        false,
    );
    run_vcpu_until(machine.bsp(), 2048, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    // Verify PCI discovery
    assert_eq!(read_ram_u32(&machine, 0x20000), 5, "NVMe at PCI dev 5");
    let pci_id = read_ram_u32(&machine, 0x20004);
    assert_eq!(pci_id & 0xffff, 0x01de, "Oxide PCI vendor ID");
    assert_eq!(pci_id >> 16, 0x0000, "Propolis NVMe device ID");

    // Verify all 3 Admin CQEs and all 3 I/O CQEs succeeded (status bits 15:1 == 0)
    for (label, base, cids) in [
        ("Admin CQ", 0x41000u64, [1u16, 2, 3]),
        ("I/O CQ", 0x43000u64, [10u16, 11, 12]),
    ] {
        for (slot, exp_cid) in cids.into_iter().enumerate() {
            let cqe = read_ram(&machine, base + (slot as u64) * 16, 16);
            let cid = u16::from_le_bytes(cqe[12..14].try_into().unwrap());
            let sp = u16::from_le_bytes(cqe[14..16].try_into().unwrap());
            assert_eq!(cid, exp_cid, "{label}[{slot}] CID mismatch");
            assert_eq!(sp & 1, 1, "{label}[{slot}] phase bit must be 1");
            assert_eq!(
                sp >> 1,
                0,
                "{label}[{slot}] non-zero NVMe status: {:#x}",
                sp >> 1
            );
        }
    }

    // Verify Identify Controller payload
    let ident = read_ram(&machine, 0x44000, 64);
    let ident_vid = u16::from_le_bytes(ident[0..2].try_into().unwrap());
    assert_eq!(ident_vid, 0x01de, "Identify Controller VID");
    assert_eq!(
        &ident[4..24],
        serial.as_slice(),
        "Identify Controller serial number"
    );

    // Verify NVMe Read DMA buffer matches written payload
    assert_eq!(
        &read_ram(&machine, 0x46000, PAYLOAD.len()),
        PAYLOAD,
        "NVMe Read DMA readback must match written sector 0"
    );

    // Verify host InMemoryBackend actually persisted the write!
    let mem = machine.acc_mem.access().unwrap();
    let ctx = MigrateCtx { mem: &mem };
    let backend_json = match backend.migrate() {
        Migrator::Single(m) => {
            let out = m.export(&ctx).unwrap();
            serde_json::to_value(&out.payload).unwrap()
        }
        _ => panic!("expected Single migrator for InMemoryBackend"),
    };
    let host_bytes: Vec<u8> = backend_json["bytes"]
        .as_array()
        .unwrap()
        .iter()
        .take(PAYLOAD.len())
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(
        host_bytes.as_slice(),
        PAYLOAD,
        "host InMemoryBackend must contain the NVMe Write payload"
    );
    drop(mem);

    nvme.halt();
    rt.block_on(backend.stop());
    backend.attachment().detach();
}

// ============================================================================
// Test 11: CPUID specialization (4 vCPUs = 2 cores x 2 SMT) + Hyper-V leaves
// ============================================================================

#[test]
fn cpuid_specialization_guest_visible_topology_and_hyperv() {
    if !have_kvm() {
        return;
    }

    let hv = Arc::new(
        HyperV::new(
            &discard_log(),
            hyperv::Features {
                reference_tsc: true,
                extended_ioapic_rte: false,
            },
        )
        .unwrap(),
    );

    let machine = Builder::new("kvm-conf-cpuid", CreateOpts::default())
        .unwrap()
        .max_cpus(4)
        .unwrap()
        .guest_hypervisor_interface(hv.clone())
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let _chipset = attach_chipset(&machine);

    // Seed base CpuidSet from KVM's supported CPUID on BSP, strip KVM's
    // 0x4000_xxxx range so Hyper-V leaves can be installed cleanly, and ensure
    // leaf 0xb exists so Specializer populates StdB topology.
    let host_vendor =
        CpuidVendor::try_from(cpuid_utils::host::query(CpuidIdent::leaf(0)))
            .unwrap_or(CpuidVendor::Amd);
    machine.bsp().set_cpuid(CpuidSet::new(host_vendor)).unwrap();
    let supported = machine.bsp().get_cpuid().unwrap();
    let mut base_set = CpuidSet::new(supported.vendor());
    for (ident, vals) in supported.iter() {
        if (0x4000_0000..0x4000_0100).contains(&ident.leaf) {
            continue;
        }
        // Clear leaf 0xb subleaves so Specializer builds them cleanly.
        if ident.leaf == 0xb {
            continue;
        }
        let _ = base_set.insert(ident, vals);
    }
    base_set
        .insert(CpuidIdent::subleaf(0xb, 0), CpuidValues::default())
        .unwrap();
    hv.add_cpuid(&mut base_set).unwrap();

    // 32-bit guest code at 0x10000 (shared by all 4 vCPUs; each vCPU gets its
    // own output buffer pointer in EDI = 0x20000 + vcpu_id * 0x100!):
    //   +0x00: leaf 0x0000_0000 (eax, ebx, ecx, edx)
    //   +0x10: leaf 0x0000_0001 (eax, ebx, ecx, edx)
    //   +0x20: leaf 0x0000_000b subleaf 0
    //   +0x30: leaf 0x0000_000b subleaf 1
    //   +0x40: leaf 0x4000_0000
    //   +0x50: leaf 0x4000_0001
    //   Then signals completion via PIO 0x305 (outb 0x305, al) and halts.
    let mut code = Vec::new();
    let emit_cpuid_store =
        |c: &mut Vec<u8>, leaf: u32, subleaf: u32, off: i32| {
            c.push(0xb8); // mov eax, leaf
            c.extend_from_slice(&leaf.to_le_bytes());
            c.push(0xb9); // mov ecx, subleaf
            c.extend_from_slice(&subleaf.to_le_bytes());
            c.extend_from_slice(&[0x0f, 0xa2]); // cpuid
            for (reg_modrm, disp) in [
                (0x87u8, off),      // mov [edi+off], eax
                (0x9fu8, off + 4),  // mov [edi+off+4], ebx
                (0x8fu8, off + 8),  // mov [edi+off+8], ecx
                (0x97u8, off + 12), // mov [edi+off+12], edx
            ] {
                c.extend_from_slice(&[0x89, reg_modrm]);
                c.extend_from_slice(&disp.to_le_bytes());
            }
        };

    emit_cpuid_store(&mut code, 0x0000_0000, 0, 0x00);
    emit_cpuid_store(&mut code, 0x0000_0001, 0, 0x10);
    emit_cpuid_store(&mut code, 0x0000_000b, 0, 0x20);
    emit_cpuid_store(&mut code, 0x0000_000b, 1, 0x30);
    emit_cpuid_store(&mut code, 0x4000_0000, 0, 0x40);
    emit_cpuid_store(&mut code, 0x4000_0001, 0, 0x50);
    // Signal done via port 0x305
    code.extend_from_slice(&[
        0xba, 0x05, 0x03, 0x00, 0x00, // mov edx, 0x305
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
        0xfa, 0xf4, // cli; hlt
    ]);
    write_ram(&machine, 0x10000, &code);

    let done_count = Arc::new(AtomicU32::new(0));
    let done_pio = done_count.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let _ = wo.read_u8();
            done_pio.fetch_add(1, Ordering::SeqCst);
        }
    });
    machine.bus_pio.register(0x305, 1, pio_fn).unwrap();

    // Specialize CPUID for each of the 4 vCPUs (2 cores x 2 SMT threads)
    let vcpus: Vec<_> = machine.vcpus().into_iter().cloned().collect();
    for vcpu in &vcpus {
        let spec = Specializer::new(NonZeroU16::new(4).unwrap())
            .with_vcpuid(vcpu.id)
            .with_cpu_topo(true, TopoKind::supported())
            .execute(base_set.clone())
            .unwrap();
        setup_vcpu_protected_mode32_with_cpuid(
            vcpu,
            0x10000,
            0x7000 + (vcpu.id as u64) * 0x400,
            spec,
        );
        vcpu.set_reg(
            vm_reg_name::VM_REG_GUEST_RDI,
            0x20000 + (vcpu.id as u64) * 0x100,
        )
        .unwrap();
    }

    // Run all 4 vCPUs concurrently until each signals completion
    let mut threads = Vec::new();
    for vcpu in vcpus {
        let done_c = done_count.clone();
        threads.push(std::thread::spawn(move || {
            let mut entry = VmEntry::Run;
            for _ in 0..32 {
                let exit = vcpu.run(&entry, false).unwrap();
                if matches!(exit.kind, VmExitKind::Inout(_)) {
                    let _ = vcpu.process_vmexit(&exit).unwrap();
                    break;
                }
                entry = vcpu.process_vmexit(&exit).unwrap();
                if done_c.load(Ordering::SeqCst) >= 4 {
                    break;
                }
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(done_count.load(Ordering::SeqCst), 4);

    let expected_vendor: [u8; 12] = match base_set.vendor() {
        CpuidVendor::Intel => *b"GenuineIntel",
        CpuidVendor::Amd => *b"AuthenticAMD",
    };

    for i in 0u32..4 {
        let base = 0x20000 + u64::from(i) * 0x100;

        // Leaf 0: vendor string (EBX, EDX, ECX)
        let l0_ebx = read_ram_u32(&machine, base + 0x04);
        let l0_ecx = read_ram_u32(&machine, base + 0x08);
        let l0_edx = read_ram_u32(&machine, base + 0x0c);
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&l0_ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&l0_edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&l0_ecx.to_le_bytes());
        assert_eq!(vendor, expected_vendor, "vCPU {i} vendor string");

        // Leaf 1: initial APIC ID in EBX[31:24], logical proc count in EBX[23:16], HTT in EDX[28]
        let l1_ebx = read_ram_u32(&machine, base + 0x14);
        let l1_edx = read_ram_u32(&machine, base + 0x1c);
        assert_eq!((l1_ebx >> 24) & 0xff, i, "vCPU {i} leaf 1 APIC ID");
        assert_eq!(
            (l1_ebx >> 16) & 0xff,
            4,
            "vCPU {i} leaf 1 LogicalProcessorCount"
        );
        assert_ne!(l1_edx & (1 << 28), 0, "vCPU {i} leaf 1 HTT bit");

        // Leaf 0xb subleaf 0 (SMT level: shift=1, threads/core=2, x2APIC ID=i)
        let lb0_eax = read_ram_u32(&machine, base + 0x20);
        let lb0_ebx = read_ram_u32(&machine, base + 0x24);
        let lb0_edx = read_ram_u32(&machine, base + 0x2c);
        assert_eq!(lb0_eax & 0x1f, 1, "vCPU {i} leaf 0xb.0 SMT shift");
        assert_eq!(lb0_ebx & 0xffff, 2, "vCPU {i} leaf 0xb.0 threads/core");
        assert_eq!(lb0_edx, i, "vCPU {i} leaf 0xb.0 x2APIC ID");

        // Leaf 0xb subleaf 1 (Core level: shift=2, logical CPUs=4, x2APIC ID=i)
        let lb1_eax = read_ram_u32(&machine, base + 0x30);
        let lb1_ebx = read_ram_u32(&machine, base + 0x34);
        let lb1_edx = read_ram_u32(&machine, base + 0x3c);
        assert_eq!(lb1_eax & 0x1f, 2, "vCPU {i} leaf 0xb.1 core shift");
        assert_eq!(lb1_ebx & 0xffff, 4, "vCPU {i} leaf 0xb.1 total LPs");
        assert_eq!(lb1_edx, i, "vCPU {i} leaf 0xb.1 x2APIC ID");

        // Leaf 0x4000_0000: Hyper-V max leaf + "Microsoft Hv"
        let hv0_eax = read_ram_u32(&machine, base + 0x40);
        let hv0_ebx = read_ram_u32(&machine, base + 0x44);
        let hv0_ecx = read_ram_u32(&machine, base + 0x48);
        let hv0_edx = read_ram_u32(&machine, base + 0x4c);
        assert_eq!(hv0_eax, 0x4000_0005, "vCPU {i} Hyper-V max leaf");
        let mut hv_sig = [0u8; 12];
        hv_sig[0..4].copy_from_slice(&hv0_ebx.to_le_bytes());
        hv_sig[4..8].copy_from_slice(&hv0_ecx.to_le_bytes());
        hv_sig[8..12].copy_from_slice(&hv0_edx.to_le_bytes());
        assert_eq!(&hv_sig, b"Microsoft Hv", "vCPU {i} Hyper-V signature");

        // Leaf 0x4000_0001: "Hv#1"
        let hv1_eax = read_ram_u32(&machine, base + 0x50);
        assert_eq!(
            hv1_eax,
            u32::from_le_bytes(*b"Hv#1"),
            "vCPU {i} Hyper-V interface ID"
        );
    }

    hv.pause();
    hv.halt();
}

// ============================================================================
// Test 12: Repeated pause / resume / 0xcf9 ACPI reset / reinit stress (10x)
// ============================================================================

#[test]
fn repeated_pause_resume_reset_stress() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-conf-stress", CreateOpts::default())
        .unwrap()
        .max_cpus(2)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    let pause_req = Arc::new(AtomicBool::new(false));
    let pause_pio = pause_req.clone();
    let pio_fn: Arc<PioFn> = Arc::new(move |_port, rwo| {
        if let RWOp::Write(wo) = rwo {
            let _ = wo.read_u8();
            pause_pio.store(true, Ordering::SeqCst);
        }
    });
    machine.bus_pio.register(0x306, 1, pio_fn).unwrap();

    // Real-mode ROM code at 0x0000:
    //   xor ax, ax; mov ds, ax
    //   inc dword [0x500]           ; pre-pause generation counter
    //   outb 0x306, 1               ; signal host for pause/resume
    //   inc dword [0x504]           ; post-resume generation counter
    //   outb 0xcf9, 0x06            ; trigger ACPI reset
    //   hlt
    let rom_code: &[u8] = &[
        0x31, 0xc0, // xor ax, ax
        0x8e, 0xd8, // mov ds, ax
        0x66, 0xff, 0x06, 0x00, 0x05, // inc dword [0x500]
        0xba, 0x06, 0x03, // mov dx, 0x306
        0xb0, 0x01, // mov al, 1
        0xee, // out dx, al
        0x66, 0xff, 0x06, 0x04, 0x05, // inc dword [0x504]
        0xba, 0xf9, 0x0c, // mov dx, 0xcf9
        0xb0, 0x06, // mov al, 0x06
        0xee, // out dx, al
        0xf4, // hlt
    ];
    write_rom(&machine, 0x0000, rom_code);
    write_rom(&machine, ROM_SIZE - 0x10, &[0xe9, 0x0d, 0x00]);

    machine.vcpu_x86_setup().unwrap();
    for vcpu in machine.vcpus() {
        vcpu.set_cpuid(CpuidSet::new(CpuidVendor::Amd)).unwrap();
        vcpu.set_default_capabs().unwrap();
    }

    let vcpus: Vec<_> = machine.vcpus().into_iter().cloned().collect();
    let bsp = &vcpus[0];
    let ap = &vcpus[1];

    const ITERATIONS: u32 = 10;
    for iter in 1..=ITERATIONS {
        pause_req.store(false, Ordering::SeqCst);

        // Run AP in background (UNINITIALIZED in KVM_RUN) during boot phase
        let ap_stop = Arc::new(AtomicBool::new(false));
        let ap_stop_t = ap_stop.clone();
        let ap_c = ap.clone();
        let ap_thread = std::thread::spawn(move || {
            run_vcpu_until(&ap_c, 64, || ap_stop_t.load(Ordering::SeqCst));
        });

        // Boot BSP until guest signals PIO 0x306 (ready for pause)
        let mut entry = VmEntry::Run;
        for _ in 0..64 {
            let exit = bsp.run(&entry, false).unwrap();
            entry = bsp.process_vmexit(&exit).unwrap();
            if pause_req.load(Ordering::SeqCst) {
                let consistent = bsp.run(&entry, true).unwrap();
                assert!(consistent.kind.is_consistent());
                break;
            }
        }
        assert!(
            pause_req.load(Ordering::SeqCst),
            "iter {iter}: guest did not reach pause point"
        );
        assert_eq!(
            read_ram_u32(&machine, 0x500),
            iter,
            "iter {iter}: pre-pause generation counter mismatch"
        );

        // Kick AP out of KVM_RUN before pausing VM
        ap_stop.store(true, Ordering::SeqCst);
        ap.barrier().unwrap();
        ap_thread.join().unwrap();

        // Pause -> brief sleep -> Resume
        machine.hdl.pause().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        machine.hdl.resume().unwrap();

        // Resume both vCPUs until guest triggers 0xcf9 ACPI reset
        let ap_stop2 = Arc::new(AtomicBool::new(false));
        let ap_stop2_t = ap_stop2.clone();
        let ap_c2 = ap.clone();
        let ap_thread2 = std::thread::spawn(move || {
            run_vcpu_until(&ap_c2, 64, || ap_stop2_t.load(Ordering::SeqCst));
        });

        run_vcpu_until(bsp, 64, || chipset.reset.load(Ordering::SeqCst));
        assert!(
            chipset.reset.load(Ordering::SeqCst),
            "iter {iter}: 0xcf9 ACPI reset did not fire"
        );
        assert_eq!(
            read_ram_u32(&machine, 0x504),
            iter,
            "iter {iter}: post-resume generation counter mismatch"
        );

        ap_stop2.store(true, Ordering::SeqCst);
        ap.barrier().unwrap();
        ap_thread2.join().unwrap();

        // Reinitialize VM & reset chipset + vCPU state for next iteration
        chipset.reset_devices();
        machine.reinitialize().unwrap();
        machine.vcpu_x86_setup().unwrap();
    }

    assert_eq!(read_ram_u32(&machine, 0x500), ITERATIONS);
    assert_eq!(read_ram_u32(&machine, 0x504), ITERATIONS);
}
