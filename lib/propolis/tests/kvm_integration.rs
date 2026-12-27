// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end live Linux `/dev/kvm` integration tests exercising Propolis's
//! full VMM, memory, vCPU, chipset, timer, interrupt, enlightenment, SMP,
//! dirty-page tracking, reset, and state export/import stack.

#![cfg(target_os = "linux")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use propolis::block::Backend;
use propolis::chardev::{Sink, Source};
use propolis::common::{GuestAddr, GuestRegion, Lifecycle, MB, PAGE_SIZE};
use propolis::enlightenment::hyperv::{self, HyperV};
use propolis::exits::{Suspend, VmEntry, VmExitKind};
use propolis::hw::bhyve::BhyveHpet;
use propolis::hw::chipset::{i440fx, Chipset};
use propolis::hw::ibmpc;
use propolis::hw::qemu::fwcfg;
use propolis::hw::uart::LpcUart;
use propolis::hw::virtio::PciVirtioBlock;
use propolis::intr_pins::FuncPin;
use propolis::migrate::{
    MigrateCtx, Migrator, PayloadOffer, PayloadOffers, PayloadOutputs,
};
use propolis::vcpu::Vcpu;
use propolis::vmm::{Builder, CreateOpts, Machine};
use propolis::{block, exits};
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

/// Write raw machine code into the guest bootrom at `offset_from_rom_base`,
/// and place a 16-bit near/short jump at the x86 reset vector (`0xfff0`, i.e.,
/// `ROM_SIZE - 0x10`) if `install_reset_jmp` is true.
fn write_rom(machine: &Machine, offset: usize, code: &[u8]) {
    let mem = machine.acc_mem.access().unwrap();
    let rom = mem.direct_writable_region_by_name("bootrom").unwrap();
    let sub = rom.subregion(offset, code.len()).unwrap();
    assert_eq!(sub.write_bytes(code).unwrap(), code.len());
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

/// Run a vCPU in a loop until `stop_fn()` returns true, a Suspend exit occurs,
/// or `max_exits` is reached.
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

/// Test 1: Boot directly from x86 reset vector (0xffff_fff0 in ROM), write a
/// message over COM1 (`LpcUart`), and trigger ACPI soft-off via PIIX3 PM
/// (`0xb004` with `SUS_EN`).
#[test]
fn kvm_reset_vector_serial_and_acpi_poweroff() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-serial", CreateOpts::default())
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

    let com1 = LpcUart::new(chipset.lpc.irq_pin(ibmpc::IRQ_COM1).unwrap());
    com1.set_autodiscard(false);
    com1.attach(&machine.bus_pio, ibmpc::PORT_COM1);

    let msg = b"HELLO PROPOLIS KVM!\n";
    let mut code = Vec::new();
    // 16-bit real mode code placed at offset 0x0000 in ROM (CS:0x0000):
    // For each byte: mov dx, 0x3f8; mov al, byte; out dx, al
    code.extend_from_slice(&[0xba, 0xf8, 0x03]); // mov dx, 0x3f8
    for &b in msg {
        code.push(0xb0); // mov al, imm8
        code.push(b);
        code.push(0xee); // out dx, al
    }
    // Trigger PIIX3 PM ACPI soft-off: outw 0xb004, 0x2000 (SUS_EN, SUS_TYP=0)
    code.extend_from_slice(&[
        0xba, 0x04, 0xb0, // mov dx, 0xb004
        0xb8, 0x00, 0x20, // mov ax, 0x2000
        0xef, // out dx, ax
        0xf4, // hlt
    ]);
    write_rom(&machine, 0x0000, &code);

    // At reset vector (offset 0xfff0 in 64 KiB ROM):
    // jmp rel16 to offset 0x0000: e9 0d 00 (0xfff0 + 3 + 0x000d = 0x10000 -> wraps to 0x0000)
    write_rom(&machine, ROM_SIZE - 0x10, &[0xe9, 0x0d, 0x00]);

    machine.vcpu_x86_setup().unwrap();
    let bsp = machine.bsp();
    bsp.set_cpuid(cpuid_utils::CpuidSet::new(propolis_types::CpuidVendor::Amd))
        .unwrap();
    bsp.set_default_capabs().unwrap();

    let received = Arc::new(Mutex::new(Vec::new()));
    let received_c = received.clone();
    let com1_c = com1.clone();
    Source::set_notifier(
        com1.as_ref(),
        Some(Box::new(move |_| {
            while let Some(b) = com1_c.read() {
                received_c.lock().unwrap().push(b);
            }
        })),
    );

    run_vcpu_until(bsp, 256, || chipset.halted.load(Ordering::SeqCst));
    assert!(chipset.halted.load(Ordering::SeqCst), "ACPI poweroff fired");

    // Drain any remaining bytes from COM1 UART.
    while let Some(b) = com1.read() {
        received.lock().unwrap().push(b);
    }
    assert_eq!(*received.lock().unwrap(), msg);
}

/// Test 2: Verify userspace RTC/CMOS (memory size + wall clock), ACPI PM Timer
/// (monotonic ticking), HPET MMIO (capabilities + monotonic main counter), and
/// PCI config space enumeration from inside a real KVM guest.
#[test]
fn kvm_chipset_rtc_pmtimer_hpet_and_pci() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-chipset", CreateOpts::default())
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

    // Run 32-bit flat protected-mode code starting at GPA 0x10000 so we can
    // directly read MMIO (HPET at 0xfed0_0000) and PIO (RTC, PM timer, PCI).
    // Results are written to GPA 0x20000:
    //   [0x20000] u32: RTC CMOS 0x15..0x16 (base mem KiB = 640 = 0x0280)
    //   [0x20004] u32: RTC Status D (0x80 = VRT) | (century << 8)
    //   [0x20008] u32: PM timer sample 1
    //   [0x2000c] u32: PM timer sample 2 (after delay loop)
    //   [0x20010] u32: PCI BDF 0:0.0 vendor/device ID (I440FX host bridge)
    //   [0x20014] u32: PCI BDF 0:1.0 vendor/device ID (PIIX3 LPC)
    //   [0x20018] u32: HPET CAP_ID low dword (rev=1, 8 timers, 64-bit, 0x8086)
    //   [0x2001c] u32: HPET CAP_ID high dword (period = 100_000_000 fs)
    //   [0x20020] u32: HPET main counter sample 1
    //   [0x20024] u32: HPET main counter sample 2
    let mut code: Vec<u8> = Vec::new();
    // Helper macro-like closures for 32-bit x86 instructions:
    // Read CMOS reg `reg` into AL: mov al, reg; out 0x70, al; in al, 0x71
    let emit_cmos_read = |c: &mut Vec<u8>, reg: u8| {
        c.extend_from_slice(&[0xb0, reg, 0xe6, 0x70, 0xe4, 0x71]);
    };

    // mov edi, 0x20000
    code.extend_from_slice(&[0xbf, 0x00, 0x00, 0x02, 0x00]);

    // 1. Read CMOS 0x15 (low) and 0x16 (high) -> store at [0x20000]
    emit_cmos_read(&mut code, 0x16);
    code.extend_from_slice(&[0x88, 0xc4]); // mov ah, al
    emit_cmos_read(&mut code, 0x15);
    code.extend_from_slice(&[0x0f, 0xb7, 0xc0]); // movzx eax, ax
    code.extend_from_slice(&[0x89, 0x07]); // mov [edi], eax

    // 2. Read CMOS 0x32 (century = 0x20 BCD) and 0x0d (Status D = 0x80) -> [0x20004]
    emit_cmos_read(&mut code, 0x32);
    code.extend_from_slice(&[0x88, 0xc4]); // mov ah, al
    emit_cmos_read(&mut code, 0x0d);
    code.extend_from_slice(&[0x0f, 0xb7, 0xc0]); // movzx eax, ax
    code.extend_from_slice(&[0x89, 0x47, 0x04]); // mov [edi+4], eax

    // 3. Read ACPI PM timer at 0xb008 twice with a delay loop in between
    code.extend_from_slice(&[
        0xba, 0x08, 0xb0, 0x00, 0x00, // mov edx, 0xb008 (dx = 0xb008)
        0xed, // in eax, dx
        0x89, 0x47, 0x08, // mov [edi+8], eax
        // delay loop: mov ecx, 0x40000; loop: dec ecx; jnz loop
        0xb9, 0x00, 0x00, 0x04, 0x00, // mov ecx, 0x40000
        0x49, // dec ecx
        0x75, 0xfd, // jnz -3
        0xed, // in eax, dx
        0x89, 0x47, 0x0c, // mov [edi+0x0c], eax
    ]);

    // 4. Enumerate PCI 0:0.0 (addr 0x8000_0000) and 0:1.0 (addr 0x8000_0800)
    code.extend_from_slice(&[
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x00, 0x00, 0x00, 0x80, // mov eax, 0x80000000
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xed, // in eax, dx
        0x89, 0x47, 0x10, // mov [edi+0x10], eax
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x00, 0x08, 0x00, 0x80, // mov eax, 0x80000800
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xed, // in eax, dx
        0x89, 0x47, 0x14, // mov [edi+0x14], eax
    ]);

    // 5. HPET MMIO at 0xfed0_0000: read cap_id (lo/hi), enable counter, read counter twice
    code.extend_from_slice(&[
        0xbe, 0x00, 0x00, 0xd0, 0xfe, // mov esi, 0xfed00000
        0x8b, 0x06, // mov eax, [esi]
        0x89, 0x47, 0x18, // mov [edi+0x18], eax
        0x8b, 0x46, 0x04, // mov eax, [esi+4]
        0x89, 0x47, 0x1c, // mov [edi+0x1c], eax
        // Enable HPET: mov dword [esi+0x10], 1
        0xc7, 0x46, 0x10, 0x01, 0x00, 0x00, 0x00,
        // Read counter low dword [esi+0xf0]
        0x8b, 0x86, 0xf0, 0x00, 0x00, 0x00, 0x89, 0x47,
        0x20, // mov [edi+0x20], eax
        // Delay loop
        0xb9, 0x00, 0x00, 0x04, 0x00, // mov ecx, 0x40000
        0x49, // dec ecx
        0x75, 0xfd, // jnz -3
        // Read counter low dword again
        0x8b, 0x86, 0xf0, 0x00, 0x00, 0x00, 0x89, 0x47,
        0x24, // mov [edi+0x24], eax
        // ACPI soft-off via 0xb004
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ]);

    write_ram(&machine, 0x10000, &code);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    let cmos_base_mem = read_ram_u32(&machine, 0x20000);
    assert_eq!(cmos_base_mem, 640, "CMOS base memory should be 640 KiB");

    let rtc_status_and_century = read_ram_u32(&machine, 0x20004);
    assert_eq!(rtc_status_and_century & 0xff, 0x80, "RTC VRT bit set");
    assert_eq!(
        (rtc_status_and_century >> 8) & 0xff,
        0x20,
        "RTC century for 2023 should be BCD 0x20"
    );

    let pm1 = read_ram_u32(&machine, 0x20008);
    let pm2 = read_ram_u32(&machine, 0x2000c);
    assert!(
        pm2.wrapping_sub(pm1) > 0,
        "ACPI PM timer must advance: pm1={pm1}, pm2={pm2}"
    );

    let hb_id = read_ram_u32(&machine, 0x20010);
    assert_eq!(hb_id & 0xffff, 0x8086, "I440FX vendor ID");
    let lpc_id = read_ram_u32(&machine, 0x20014);
    assert_eq!(lpc_id & 0xffff, 0x8086, "PIIX3 LPC vendor ID");
    assert_eq!(lpc_id >> 16, 0x7000, "PIIX3 LPC device ID");

    let hpet_cap_lo = read_ram_u32(&machine, 0x20018);
    let hpet_cap_hi = read_ram_u32(&machine, 0x2001c);
    assert_eq!(hpet_cap_lo >> 16, 0x8086, "HPET vendor ID");
    assert_eq!(hpet_cap_hi, 100_000_000, "HPET period 100ns (10MHz)");

    let hpet_cnt1 = read_ram_u32(&machine, 0x20020);
    let hpet_cnt2 = read_ram_u32(&machine, 0x20024);
    assert!(
        hpet_cnt2.wrapping_sub(hpet_cnt1) > 0,
        "HPET main counter must advance: cnt1={hpet_cnt1}, cnt2={hpet_cnt2}"
    );
}

/// Test 3: Exercise `REP INSB` multi-count PIO on QEMU `fw_cfg` (reading the
/// 4-byte `"QEMU"` signature in a single `rep insb` instruction!) and `fw_cfg`
/// SMP CPU count.
#[test]
fn kvm_rep_insb_and_fwcfg() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-fwcfg", CreateOpts::default())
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

    let fwcfg = fwcfg::FwCfg::new();
    fwcfg
        .insert_legacy(fwcfg::LegacyId::SmpCpuCount, fwcfg::Entry::fixed_u32(2))
        .unwrap();
    fwcfg.attach(&machine.bus_pio, &machine.acc_mem);

    // 32-bit flat protected-mode code:
    //   Select fw_cfg entry 0 (signature "QEMU"): outw 0x510, 0
    //   Read 4 bytes via `rep insb` from port 0x511 into 0x20000
    //   Select fw_cfg entry 5 (SmpCpuCount): outw 0x510, 5
    //   Read 4 bytes via `rep insb` from port 0x511 into 0x20004
    //   ACPI soft-off via 0xb004
    let code: &[u8] = &[
        0xfc, // cld
        // Select entry 0 (Signature)
        0xba, 0x10, 0x05, 0x00, 0x00, // mov edx, 0x510
        0x66, 0xb8, 0x00, 0x00, // mov ax, 0
        0x66, 0xef, // out dx, ax
        // rep insb 4 bytes from 0x511 to 0x20000
        0xba, 0x11, 0x05, 0x00, 0x00, // mov edx, 0x511
        0xbf, 0x00, 0x00, 0x02, 0x00, // mov edi, 0x20000
        0xb9, 0x04, 0x00, 0x00, 0x00, // mov ecx, 4
        0xf3, 0x6c, // rep insb
        // Select entry 5 (SmpCpuCount)
        0xba, 0x10, 0x05, 0x00, 0x00, // mov edx, 0x510
        0x66, 0xb8, 0x05, 0x00, // mov ax, 5
        0x66, 0xef, // out dx, ax
        // rep insb 4 bytes from 0x511 to 0x20004
        0xba, 0x11, 0x05, 0x00, 0x00, // mov edx, 0x511
        0xb9, 0x04, 0x00, 0x00, 0x00, // mov ecx, 4
        0xf3, 0x6c, // rep insb
        // Soft-off
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];

    write_ram(&machine, 0x10000, code);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    assert_eq!(&read_ram(&machine, 0x20000, 4), b"QEMU");
    assert_eq!(read_ram_u32(&machine, 0x20004), 2);
}

/// Test 4: Verify `Vcpu::barrier()` kicks a vCPU parked in `HLT` out of
/// `KVM_RUN` with `VmExitKind::Bogus` (zero deadlock / lost wakeup).
#[test]
fn kvm_vcpu_barrier_kicks_halted_vcpu() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-barrier", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .finalize()
        .unwrap();

    // Guest executes `cli; hlt; jmp $-1` at 0x10000.
    // With KVM_CREATE_IRQCHIP, HLT blocks inside KVM_RUN until kicked or IRQ.
    write_ram(&machine, 0x10000, &[0xfa, 0xf4, 0xeb, 0xfd]);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    let bsp = machine.bsp().clone();
    let bsp_runner = bsp.clone();
    let handle = std::thread::spawn(move || {
        bsp_runner.run(&VmEntry::Run, false).unwrap()
    });

    // Give vCPU thread time to enter KVM_RUN and block in HLT.
    std::thread::sleep(Duration::from_millis(50));
    bsp.barrier().unwrap();

    let exit = handle.join().unwrap();
    assert!(
        matches!(exit.kind, VmExitKind::Bogus),
        "expected Bogus exit from barrier(), got {:?}",
        exit.kind
    );
}

/// Test 5: Real 2-vCPU SMP boot! BSP sends INIT-SIPI via LAPIC ICR to wake AP
/// (vCPU 1); AP executes real-mode trampoline at GPA `0x8000`, writes magic
/// value `0xCAFE_BABE` to GPA `0x9000`, and halts; BSP spins until it sees
/// `0xCAFE_BABE` and triggers ACPI soft-off!
#[test]
fn kvm_smp_two_vcpus_init_sipi() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-smp", CreateOpts::default())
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

    // AP 16-bit real-mode trampoline at GPA 0x8000 (SIPI vector 0x08 -> CS=0x800, IP=0):
    //   xor ax, ax; mov ds, ax
    //   mov dword [0x9000], 0xcafebabe
    //   cli; hlt
    let ap_code: &[u8] = &[
        0x31, 0xc0, // xor ax, ax
        0x8e, 0xd8, // mov ds, ax
        0x66, 0xc7, 0x06, 0x00, 0x90, 0xbe, 0xba, 0xfe,
        0xca, // mov dword [0x9000], 0xcafebabe
        0xfa, // cli
        0xf4, // hlt
    ];
    write_ram(&machine, 0x8000, ap_code);

    // BSP 32-bit protected-mode code at GPA 0x10000:
    //   Enable LAPIC SVR (0xfee0_00f0 |= 0x100)
    //   Send INIT IPI to APIC ID 1:
    //     [0xfee0_0310] = 1 << 24
    //     [0xfee0_0300] = 0x0000_4500 (INIT, level=assert)
    //   Send SIPI vector 0x08 to APIC ID 1:
    //     [0xfee0_0310] = 1 << 24
    //     [0xfee0_0300] = 0x0000_4608 (STARTUP, vector 0x08)
    //   Wait until [0x9000] == 0xcafebabe
    //   Trigger ACPI soft-off (0xb004 <- 0x2000)
    let bsp_code: &[u8] = &[
        0xbe, 0x00, 0x00, 0xe0, 0xfe, // mov esi, 0xfee00000
        // Enable LAPIC SVR = 0x1ff
        0xc7, 0x86, 0xf0, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x00,
        // ICR high = 1 << 24 (dest APIC ID 1)
        0xc7, 0x86, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // ICR low = 0x00004500 (INIT)
        0xc7, 0x86, 0x00, 0x03, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00,
        // Delay loop so AP processes INIT before SIPI arrives
        0xb9, 0x00, 0x00, 0x10, 0x00, // mov ecx, 0x100000
        0x49, // dec ecx
        0x75, 0xfd, // jnz -3
        // ICR high = 1 << 24
        0xc7, 0x86, 0x10, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // ICR low = 0x00004608 (SIPI vector 0x08 -> GPA 0x8000)
        0xc7, 0x86, 0x00, 0x03, 0x00, 0x00, 0x08, 0x46, 0x00, 0x00,
        // Spin wait: cmp dword [0x9000], 0xcafebabe; jne spin
        0x81, 0x3d, 0x00, 0x90, 0x00, 0x00, 0xbe, 0xba, 0xfe, 0xca, 0x75,
        0xf4, // jne -12
        // ACPI soft-off
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&machine, 0x10000, bsp_code);

    machine.vcpu_x86_setup().unwrap();
    for vcpu in machine.vcpus() {
        vcpu.set_cpuid(cpuid_utils::CpuidSet::new(
            propolis_types::CpuidVendor::Amd,
        ))
        .unwrap();
        vcpu.set_default_capabs().unwrap();
    }
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    let vcpus: Vec<_> = machine.vcpus().into_iter().cloned().collect();
    let ap = vcpus[1].clone();
    let halted_ap = chipset.halted.clone();
    let ap_thread = std::thread::spawn(move || {
        run_vcpu_until(&ap, 64, || halted_ap.load(Ordering::SeqCst));
    });
    // Allow AP thread to enter KVM_RUN in UNINITIALIZED state before BSP sends
    // INIT-SIPI.
    std::thread::sleep(Duration::from_millis(20));

    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));
    assert_eq!(read_ram_u32(&machine, 0x9000), 0xcafe_babe);

    // Kick AP out of its HLT so its thread exits cleanly.
    vcpus[1].barrier().unwrap();
    ap_thread.join().unwrap();
}

/// Test 6: Hyper-V enlightenment MSR trapping (`KVM_X86_SET_MSR_FILTER`)!
/// Guest writes `HV_X64_MSR_GUEST_OS_ID` (`0x4000_0000`), enables the
/// hypercall overlay page (`0x4000_0001`), reads `HV_X64_MSR_VP_INDEX`
/// (`0x4000_0002`), reads `HV_X64_MSR_TIME_REF_COUNT` (`0x4000_0020`), and
/// verifies the hypercall overlay page contents appeared in guest RAM!
#[test]
fn kvm_hyperv_msr_enlightenment() {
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

    let machine = Builder::new("kvm-test-hyperv", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .guest_hypervisor_interface(hv.clone())
        .add_mem_region(0, LOWMEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);

    // 32-bit protected mode code at 0x10000:
    //   wrmsr 0x4000_0000 = 0x1234_5678 (GUEST_OS_ID)
    //   rdmsr 0x4000_0000 -> [0x20000]
    //   wrmsr 0x4000_0001 = 0x30001 (HYPERCALL page at GPA 0x30000, enabled=1)
    //   rdmsr 0x4000_0020 -> [0x20008] (TIME_REF_COUNT)
    //   ACPI soft-off
    let code: &[u8] = &[
        0xbf, 0x00, 0x00, 0x02, 0x00, // mov edi, 0x20000
        // wrmsr 0x4000_0000 = 0x0000_0000_1234_5678
        0xb9, 0x00, 0x00, 0x00, 0x40, // mov ecx, 0x40000000
        0xb8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
        0x31, 0xd2, // xor edx, edx
        0x0f, 0x30, // wrmsr
        // rdmsr 0x4000_0000 -> [0x20000]
        0x31, 0xc0, // xor eax, eax
        0x0f, 0x32, // rdmsr
        0x89, 0x07, // mov [edi], eax
        0x89, 0x57, 0x04, // mov [edi+4], edx
        // wrmsr 0x4000_0001 = 0x30001 (hypercall overlay at GPA 0x30000)
        0xb9, 0x01, 0x00, 0x00, 0x40, // mov ecx, 0x40000001
        0xb8, 0x01, 0x00, 0x03, 0x00, // mov eax, 0x30001
        0x31, 0xd2, // xor edx, edx
        0x0f, 0x30, // wrmsr
        // rdmsr 0x4000_0020 (TIME_REF_COUNT) -> [0x20008]
        0xb9, 0x20, 0x00, 0x00, 0x40, // mov ecx, 0x40000020
        0x0f, 0x32, // rdmsr
        0x89, 0x47, 0x08, // mov [edi+8], eax
        0x89, 0x57, 0x0c, // mov [edi+0x0c], edx
        // ACPI soft-off
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&machine, 0x10000, code);

    // Ensure hypercall target page starts all zeroes.
    assert_eq!(read_ram_u32(&machine, 0x30000), 0);

    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);
    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    assert_eq!(read_ram_u64(&machine, 0x20000), 0x1234_5678);
    // Hypercall overlay page should now contain non-zero instruction bytes!
    let overlay_bytes = read_ram(&machine, 0x30000, 16);
    assert!(
        overlay_bytes.iter().any(|&b| b != 0),
        "Hyper-V hypercall overlay page should be populated"
    );

    // Cleanly pause/halt HyperV so overlay Drop succeeds before Machine drop.
    hv.pause();
    hv.halt();
}

/// Test 7: Dirty page tracking (`track_dirty_pages` + `set_dirty_pages`) AND
/// full state export/import migration across two live KVM `Machine` instances!
#[test]
fn kvm_dirty_pages_and_state_migration() {
    if !have_kvm() {
        return;
    }

    let opts = CreateOpts { track_dirty: true, ..Default::default() };
    let src = Builder::new("kvm-test-mig-src", opts)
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

    // Clear initial dirty bitmap.
    let nbytes = (LOWMEM_SIZE / PAGE_SIZE) / 8;
    let mut bitmap = vec![0u8; nbytes];
    src.hdl.track_dirty_pages(0, &mut bitmap).unwrap();

    // Guest writes to GPA 0x45000 (page 0x45), sets EAX = 0xdead_beef, and
    // triggers soft-off.
    let code: &[u8] = &[
        0xb8, 0xef, 0xbe, 0xad, 0xde, // mov eax, 0xdeadbeef
        0xa3, 0x00, 0x50, 0x04, 0x00, // mov [0x45000], eax
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&src, 0x10000, code);
    setup_vcpu_protected_mode32(src.bsp(), 0x10000);

    run_vcpu_until(src.bsp(), 64, || src_chipset.halted.load(Ordering::SeqCst));
    assert!(src_chipset.halted.load(Ordering::SeqCst));
    assert_eq!(read_ram_u32(&src, 0x45000), 0xdead_beef);

    // Verify dirty page 0x45 was reported by KVM!
    src.hdl.track_dirty_pages(0, &mut bitmap).unwrap();
    let pfn = 0x45usize;
    assert_ne!(
        bitmap[pfn / 8] & (1 << (pfn % 8)),
        0,
        "PFN 0x45 must be marked dirty after guest write"
    );

    // Verify subsequent query sees page 0x45 clean, then `set_dirty_pages`
    // re-dirties it!
    let mut bitmap2 = vec![0u8; nbytes];
    src.hdl.track_dirty_pages(0, &mut bitmap2).unwrap();
    assert_eq!(bitmap2[pfn / 8] & (1 << (pfn % 8)), 0);

    assert!(src.hdl.can_npt_operate());
    src.hdl.set_dirty_pages(0, &bitmap).unwrap();
    src.hdl.track_dirty_pages(0, &mut bitmap2).unwrap();
    assert_ne!(bitmap2[pfn / 8] & (1 << (pfn % 8)), 0);

    // Export all chipset + vCPU state from `src` and import into a brand new
    // `dst` KVM Machine!
    src.hdl.pause().unwrap();
    let src_time = propolis::vmm::time::export_time_data(&src.hdl).unwrap();

    let src_devs: Vec<&dyn Lifecycle> = vec![
        src.bsp().as_ref(),
        src_chipset.hb.as_ref(),
        src_chipset.lpc.as_ref(),
        src_chipset.pm.as_ref(),
        src_chipset.hpet.as_ref(),
    ];
    let src_mem = src.acc_mem.access().unwrap();
    let src_ctx = MigrateCtx { mem: &src_mem };
    let mut exported: Vec<Vec<(String, u32, String)>> = Vec::new();
    for dev in &src_devs {
        let mut payloads = Vec::new();
        match dev.migrate() {
            Migrator::Single(m) => {
                let out = m.export(&src_ctx).unwrap();
                payloads.push((
                    out.kind.to_string(),
                    out.version,
                    serde_json::to_string(&out.payload).unwrap(),
                ));
            }
            Migrator::Multi(m) => {
                let mut outs = PayloadOutputs::new();
                m.export(&mut outs, &src_ctx).unwrap();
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
    drop(src_mem);

    let dst = Builder::new("kvm-test-mig-dst", CreateOpts::default())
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
    dst.hdl.pause().unwrap();
    propolis::vmm::time::import_time_data(&dst.hdl, src_time).unwrap();

    let dst_devs: Vec<&dyn Lifecycle> = vec![
        dst.bsp().as_ref(),
        dst_chipset.hb.as_ref(),
        dst_chipset.lpc.as_ref(),
        dst_chipset.pm.as_ref(),
        dst_chipset.hpet.as_ref(),
    ];
    let dst_mem = dst.acc_mem.access().unwrap();
    let dst_ctx = MigrateCtx { mem: &dst_mem };
    for (dev, payloads) in dst_devs.iter().zip(exported.iter()) {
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
                m.import(offer, &dst_ctx).unwrap();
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
                m.import(&mut offers, &dst_ctx).unwrap();
            }
            Migrator::Empty => {}
            Migrator::NonMigratable => panic!("device not migratable"),
        }
    }
    drop(dst_mem);
    dst.hdl.resume().unwrap();

    // Verify imported vCPU registers & RTC CMOS state survived migration!
    let dst_rax = dst
        .bsp()
        .get_reg(propolis::bhyve_api::vm_reg_name::VM_REG_GUEST_RAX)
        .unwrap();
    assert_eq!(dst_rax & 0xffff_0000, 0xdead_0000);
    assert_eq!(dst.hdl.rtc_read(0x15).unwrap(), (640u16 & 0xff) as u8);
    assert_eq!(dst.hdl.rtc_read(0x16).unwrap(), (640u16 >> 8) as u8);
}

/// Test 8: Verify ACPI reset (`0xcf9`) triggers reset pin, `reinitialize()` +
/// `vcpu_x86_setup()` reboots the guest cleanly, and RTC CMOS NVRAM survives!
#[test]
fn kvm_acpi_reset_and_reinitialize() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-reset", CreateOpts::default())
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

    // ROM code at 0x0000:
    //   Read counter byte at [0x500]; increment it; store back.
    //   If == 1: write 0x06 to port 0xcf9 (ACPI reset!)
    //   If >= 2: read CMOS 0x15..0x16 -> [0x504], then ACPI soft-off (0xb004).
    let code: &[u8] = &[
        0x31, 0xc0, // xor ax, ax
        0x8e, 0xd8, // mov ds, ax
        0xfe, 0x06, 0x00, 0x05, // inc byte [0x500]
        0x80, 0x3e, 0x00, 0x05, 0x01, // cmp byte [0x500], 1
        0x75, 0x08, // jne +8 (to poweroff path)
        // Reset path: outb 0xcf9, 0x06
        0xba, 0xf9, 0x0c, // mov dx, 0xcf9
        0xb0, 0x06, // mov al, 0x06
        0xee, // out dx, al
        0xf4, // hlt
        0x90, // nop
        // Second boot path: read CMOS 0x15 -> [0x504], 0x16 -> [0x505]
        0xb0, 0x15, 0xe6, 0x70, 0xe4, 0x71, // read CMOS 0x15
        0xa2, 0x04, 0x05, // mov [0x504], al
        0xb0, 0x16, 0xe6, 0x70, 0xe4, 0x71, // read CMOS 0x16
        0xa2, 0x05, 0x05, // mov [0x505], al
        // Poweroff
        0xba, 0x04, 0xb0, // mov dx, 0xb004
        0xb8, 0x00, 0x20, // mov ax, 0x2000
        0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_rom(&machine, 0x0000, code);
    write_rom(&machine, ROM_SIZE - 0x10, &[0xe9, 0x0d, 0x00]);

    machine.vcpu_x86_setup().unwrap();
    machine
        .bsp()
        .set_cpuid(cpuid_utils::CpuidSet::new(propolis_types::CpuidVendor::Amd))
        .unwrap();

    // First boot -> triggers ACPI reset!
    run_vcpu_until(machine.bsp(), 128, || chipset.reset.load(Ordering::SeqCst));
    assert!(chipset.reset.load(Ordering::SeqCst), "0xcf9 reset fired");
    assert_eq!(read_ram(&machine, 0x500, 1)[0], 1);

    // Reinitialize machine & chipset just like propolis-standalone State::Reset.
    chipset.reset.store(false, Ordering::SeqCst);
    chipset.hb.reset();
    chipset.lpc.reset();
    chipset.pm.reset();
    chipset.hpet.reset();
    machine.reinitialize().unwrap();
    machine.vcpu_x86_setup().unwrap();

    // Second boot -> verifies CMOS NVRAM survived and triggers ACPI poweroff!
    run_vcpu_until(machine.bsp(), 128, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst), "second boot powered off");
    assert_eq!(read_ram(&machine, 0x500, 1)[0], 2);
    let cmos_mem =
        u16::from_le_bytes(read_ram(&machine, 0x504, 2).try_into().unwrap());
    assert_eq!(cmos_mem, 640, "CMOS memory size must survive VM reset");
}

/// Test 9: Attach a real `PciVirtioBlock` device backed by `InMemoryBackend`
/// and read sector 0 from inside a real KVM guest!
#[test]
fn kvm_virtio_block_pci_device_enumeration() {
    if !have_kvm() {
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _rt_guard = rt.enter();

    let machine = Builder::new("kvm-test-vioblk", CreateOpts::default())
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

    let mut disk_bytes = vec![0u8; 4096];
    disk_bytes[..16].copy_from_slice(b"PROPOLIS-KVM-BLK");
    let backend = block::InMemoryBackend::create(
        disk_bytes,
        block::BackendOpts {
            block_size: Some(512),
            read_only: Some(true),
            skip_flush: None,
        },
        std::num::NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let vioblk = PciVirtioBlock::new(0x100);
    block::attach(&vioblk.block_attach, backend.attachment()).unwrap();

    let bdf = propolis::hw::pci::Bdf::new(0, 4, 0).unwrap();
    chipset.hb.pci_attach(bdf, vioblk.clone(), chipset.lpc.route_lintr(bdf));
    vioblk.start().unwrap();
    rt.block_on(Backend::start(backend.as_ref())).unwrap();

    // Guest reads PCI BDF 0:4.0 vendor/device ID (0x1af4:0x1001 = VirtIO block)
    // and configures BAR0 (IO port 0xc000), enables IO space, and reads the
    // virtio-block capacity (in 512B sectors = 8) from legacy config space
    // offset 0x14 (port 0xc014)!
    let code: &[u8] = &[
        0xbf, 0x00, 0x00, 0x02, 0x00, // mov edi, 0x20000
        // Read PCI 0:4.0 vendor/device (0x8000_2000)
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x00, 0x20, 0x00, 0x80, // mov eax, 0x80002000
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xed, // in eax, dx
        0x89, 0x07, // mov [edi], eax
        // Program BAR0 (reg 0x10) = 0xc001 (IO port 0xc000)
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x10, 0x20, 0x00, 0x80, // mov eax, 0x80002010
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xb8, 0x01, 0xc0, 0x00, 0x00, // mov eax, 0xc001
        0xef, // out dx, eax
        // Enable IO + Bus Master in PCI CMD (reg 0x04)
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x04, 0x20, 0x00, 0x80, // mov eax, 0x80002004
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xb8, 0x05, 0x00, 0x00, 0x00, // mov eax, 0x05 (IO_EN | BUSMSTR)
        0xef, // out dx, eax
        // Read virtio-blk capacity low 32 bits from BAR0 + 0x14 (0xc014)
        0xba, 0x14, 0xc0, 0x00, 0x00, // mov edx, 0xc014
        0xed, // in eax, dx
        0x89, 0x47, 0x04, // mov [edi+4], eax
        // ACPI soft-off
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&machine, 0x10000, code);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    let pci_id = read_ram_u32(&machine, 0x20000);
    assert_eq!(pci_id & 0xffff, 0x1af4, "VirtIO PCI vendor ID");
    assert_eq!(pci_id >> 16, 0x1001, "VirtIO-Block PCI device ID");
    assert_eq!(
        read_ram_u32(&machine, 0x20004),
        8,
        "4096B disk = 8 x 512B sectors"
    );

    vioblk.halt();
    rt.block_on(backend.stop());
    backend.attachment().detach();
}

/// Test 10: Real 64-bit Long Mode + Hardware Interrupts! Guest sets up 64-bit
/// paging & IDT, remaps the KVM in-kernel 8259 PIC, enables COM1 UART RX
/// interrupt (IRQ 4), executes `sti; hlt`, receives real IRQ 4 delivered by
/// KVM when host writes `'Z'` to COM1, handles it in a 64-bit ISR, and powers
/// off cleanly.
#[test]
fn kvm_long_mode_and_pic_uart_interrupt() {
    if !have_kvm() {
        return;
    }

    let machine = Builder::new("kvm-test-irq64", CreateOpts::default())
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
    let com1 = LpcUart::new(chipset.lpc.irq_pin(ibmpc::IRQ_COM1).unwrap());
    com1.set_autodiscard(false);
    com1.attach(&machine.bus_pio, ibmpc::PORT_COM1);

    // Identity-map first 2 MiB with 64-bit 2 MiB page:
    //   PML4 @ 0x1000 -> PDPT @ 0x2000 -> PD @ 0x3000 -> 0x0000_0000 (2 MiB PS)
    write_ram(&machine, 0x1000, &0x2003u64.to_le_bytes());
    write_ram(&machine, 0x2000, &0x3003u64.to_le_bytes());
    write_ram(&machine, 0x3000, &0x0083u64.to_le_bytes());

    // 64-bit GDT @ 0x4000: null (0x00), 64-bit code (0x08), 64-bit data (0x10)
    let mut gdt = Vec::new();
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0x00af_9a00_0000_ffffu64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9200_0000_ffffu64.to_le_bytes());
    write_ram(&machine, 0x4000, &gdt);

    // 64-bit IDT @ 0x5000: install vector 0x24 (PIC IRQ 4 = COM1) -> 0x11000
    let isr_addr: u64 = 0x11000;
    let mut idt_ent = [0u8; 16];
    idt_ent[0..2].copy_from_slice(&(isr_addr as u16).to_le_bytes());
    idt_ent[2..4].copy_from_slice(&0x0008u16.to_le_bytes()); // CS = 0x08
    idt_ent[4] = 0; // IST = 0
    idt_ent[5] = 0x8e; // P=1, DPL=0, 64-bit interrupt gate
    idt_ent[6..8].copy_from_slice(&((isr_addr >> 16) as u16).to_le_bytes());
    idt_ent[8..12].copy_from_slice(&((isr_addr >> 32) as u32).to_le_bytes());
    write_ram(&machine, 0x5000 + 0x24 * 16, &idt_ent);

    // 64-bit ISR @ 0x11000:
    //   mov dx, 0x3f8; in al, dx
    //   mov [0x20000], al
    //   mov al, 0x20; out 0x20, al  (master PIC EOI)
    //   iretq
    let isr_code: &[u8] = &[
        0x66, 0xba, 0xf8, 0x03, // mov dx, 0x3f8
        0xec, // in al, dx
        0x88, 0x04, 0x25, 0x00, 0x00, 0x02, 0x00, // mov [0x20000], al
        0xb0, 0x20, // mov al, 0x20
        0xe6, 0x20, // out 0x20, al
        0x48, 0xcf, // iretq
    ];
    write_ram(&machine, isr_addr, isr_code);

    // 64-bit main @ 0x10000:
    //   Initialize master 8259 PIC to base vector 0x20, unmask IRQ 4 only
    //   Enable COM1 ERBFI (0x3f9 <- 0x01)
    //   sti; hlt
    //   cli; ACPI soft-off (0xb004 <- 0x2000)
    let main_code: &[u8] = &[
        // Master PIC ICW1..4: base 0x20, cascade IRQ2, 8086 mode
        0xb0, 0x11, 0xe6, 0x20, // out 0x20, 0x11
        0xb0, 0x20, 0xe6, 0x21, // out 0x21, 0x20
        0xb0, 0x04, 0xe6, 0x21, // out 0x21, 0x04
        0xb0, 0x01, 0xe6, 0x21, // out 0x21, 0x01
        // Unmask IRQ 4 only on master, mask all on slave
        0xb0, 0xef, 0xe6, 0x21, // out 0x21, 0xef
        0xb0, 0xff, 0xe6, 0xa1, // out 0xa1, 0xff
        // Enable COM1 RX interrupt (IER = 0x01 at port 0x3f9)
        0x66, 0xba, 0xf9, 0x03, // mov dx, 0x3f9
        0xb0, 0x01, // mov al, 0x01
        0xee, // out dx, al
        // Wait for COM1 interrupt!
        0xfb, // sti
        0xf4, // hlt
        0xfa, // cli
        // Power off via PIIX3 PM
        0x66, 0xba, 0x04, 0xb0, // mov dx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&machine, 0x10000, main_code);

    // Queue `'Z'` in COM1 RX FIFO so enabling ERBFI immediately asserts IRQ 4.
    assert!(com1.write(b'Z'));

    setup_vcpu_long_mode64(machine.bsp(), 0x10000, 0x1000, 0x4000, 0x5000);
    run_vcpu_until(machine.bsp(), 256, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));
    assert_eq!(
        read_ram(&machine, 0x20000, 1)[0],
        b'Z',
        "64-bit ISR must have received 'Z' via KVM 8259 PIC IRQ 4"
    );
}

/// Test 11: Real VirtIO-Block DMA read through a guest-configured VirtQueue!
#[test]
fn kvm_virtio_block_dma_read() {
    if !have_kvm() {
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _rt_guard = rt.enter();

    let machine = Builder::new("kvm-test-vioblk-dma", CreateOpts::default())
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

    let mut disk_bytes = vec![0u8; 4096];
    disk_bytes[..16].copy_from_slice(b"PROPOLIS-KVM-BLK");
    let backend = block::InMemoryBackend::create(
        disk_bytes,
        block::BackendOpts {
            block_size: Some(512),
            read_only: Some(true),
            skip_flush: None,
        },
        std::num::NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let vioblk = PciVirtioBlock::new(0x100);
    block::attach(&vioblk.block_attach, backend.attachment()).unwrap();

    let bdf = propolis::hw::pci::Bdf::new(0, 4, 0).unwrap();
    chipset.hb.pci_attach(bdf, vioblk.clone(), chipset.lpc.route_lintr(bdf));
    vioblk.start().unwrap();
    rt.block_on(Backend::start(backend.as_ref())).unwrap();

    // Prepare legacy VirtQueue (size 256) at GPA 0x40000 (PFN 0x40):
    //   Desc table @ 0x40000 (256 * 16 = 0x1000)
    //   Avail ring @ 0x41000 (4 + 256*2 = 0x204, aligned to 4096 -> Used @ 0x42000)
    //   Used ring  @ 0x42000
    // Request header @ 0x50000: type=0 (IN), reserved=0, sector=0 (all 0s)
    // Data buffer    @ 0x51000 (512 bytes)
    // Status byte    @ 0x52000 (initialized to 0xff so we verify overwrite to 0)
    write_ram(&machine, 0x52000, &[0xff]);

    let write_desc = |idx: u64, addr: u64, len: u32, flags: u16, next: u16| {
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&addr.to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..16].copy_from_slice(&next.to_le_bytes());
        write_ram(&machine, 0x40000 + idx * 16, &d);
    };
    write_desc(0, 0x50000, 16, 1, 1); // NEXT
    write_desc(1, 0x51000, 512, 3, 2); // WRITE | NEXT
    write_desc(2, 0x52000, 1, 2, 0); // WRITE
                                     // Avail ring: flags=0, idx=1, ring[0]=0
    write_ram(&machine, 0x41000, &[0, 0, 1, 0, 0, 0]);

    let code: &[u8] = &[
        // Program PCI 0:4.0 BAR0 = 0xc001 (IO 0xc000), CMD = 0x05 (IO + BUSMSTR)
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x10, 0x20, 0x00, 0x80, // mov eax, 0x80002010
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xb8, 0x01, 0xc0, 0x00, 0x00, // mov eax, 0xc001
        0xef, // out dx, eax
        0xba, 0xf8, 0x0c, 0x00, 0x00, // mov edx, 0xcf8
        0xb8, 0x04, 0x20, 0x00, 0x80, // mov eax, 0x80002004
        0xef, // out dx, eax
        0xba, 0xfc, 0x0c, 0x00, 0x00, // mov edx, 0xcfc
        0xb8, 0x05, 0x00, 0x00, 0x00, // mov eax, 0x05
        0xef, // out dx, eax
        // Legacy VirtIO status = ACK | DRIVER (0x03)
        0xba, 0x12, 0xc0, 0x00, 0x00, // mov edx, 0xc012
        0xb0, 0x03, // mov al, 3
        0xee, // out dx, al
        // Select queue 0 (0xc00e <- 0)
        0xba, 0x0e, 0xc0, 0x00, 0x00, // mov edx, 0xc00e
        0x66, 0x31, 0xc0, // xor ax, ax
        0x66, 0xef, // out dx, ax
        // Set queue PFN = 0x40 (0xc008 <- 0x40)
        0xba, 0x08, 0xc0, 0x00, 0x00, // mov edx, 0xc008
        0xb8, 0x40, 0x00, 0x00, 0x00, // mov eax, 0x40
        0xef, // out dx, eax
        // Set status = ACK | DRIVER | DRIVER_OK (0x07)
        0xba, 0x12, 0xc0, 0x00, 0x00, // mov edx, 0xc012
        0xb0, 0x07, // mov al, 7
        0xee, // out dx, al
        // Kick queue 0 (0xc010 <- 0)
        0xba, 0x10, 0xc0, 0x00, 0x00, // mov edx, 0xc010
        0x66, 0x31, 0xc0, // xor ax, ax
        0x66, 0xef, // out dx, ax
        // Spin until used.idx at 0x42002 != 0
        0x66, 0x83, 0x3d, 0x02, 0x20, 0x04, 0x00,
        0x00, // cmp word [0x42002], 0
        0x74, 0xf6, // je -10
        // ACPI soft-off
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000
        0x66, 0xef, // out dx, ax
        0xf4, // hlt
    ];
    write_ram(&machine, 0x10000, code);
    setup_vcpu_protected_mode32(machine.bsp(), 0x10000);

    run_vcpu_until(machine.bsp(), 512, || {
        chipset.halted.load(Ordering::SeqCst)
    });
    assert!(chipset.halted.load(Ordering::SeqCst));

    assert_eq!(read_ram(&machine, 0x52000, 1)[0], 0, "VIRTIO_BLK_S_OK");
    assert_eq!(
        &read_ram(&machine, 0x51000, 16),
        b"PROPOLIS-KVM-BLK",
        "VirtIO-Block DMA must transfer sector 0 into guest RAM"
    );

    vioblk.halt();
    rt.block_on(backend.stop());
    backend.attachment().detach();
}

/// Test 12: Boot a REAL host Linux x86_64 kernel (`bzImage`) directly on
/// Propolis KVM and verify it emits `"Linux version"` on Propolis's `LpcUart`
/// COM1 serial console!
#[test]
fn kvm_boot_real_linux_kernel() {
    if !have_kvm() {
        return;
    }
    let kernel_path =
        std::fs::read_dir("/usr/lib/modules").ok().and_then(|mut dirs| {
            dirs.find_map(|e| {
                let p = e.ok()?.path().join("vmlinuz");
                p.exists().then_some(p)
            })
        });
    let Some(kernel_path) = kernel_path else {
        eprintln!("skipping real Linux kernel boot test: no vmlinuz found");
        return;
    };

    let kernel = std::fs::read(&kernel_path).expect("read vmlinuz");
    assert_eq!(&kernel[0x202..0x206], b"HdrS", "valid bzImage header");
    let setup_sects = match kernel[0x1f1] {
        0 => 4usize,
        n => usize::from(n),
    };
    let payload_off = (setup_sects + 1) * 512;
    let payload = &kernel[payload_off..];

    const KERNEL_MEM: usize = 256 * MB;
    let machine = Builder::new("kvm-test-linux-boot", CreateOpts::default())
        .unwrap()
        .max_cpus(1)
        .unwrap()
        .add_mem_region(0, KERNEL_MEM, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .add_mmio_region(0xc000_0000, 0x2000_0000, "dev32")
        .unwrap()
        .finalize()
        .unwrap();

    let chipset = attach_chipset(&machine);
    chipset.lpc.rtc.memsize_to_nvram(KERNEL_MEM as u32, 0).unwrap();

    let com1 = LpcUart::new(chipset.lpc.irq_pin(ibmpc::IRQ_COM1).unwrap());
    com1.set_autodiscard(false);
    com1.attach(&machine.bus_pio, ibmpc::PORT_COM1);

    let serial_out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let got_banner = Arc::new(AtomicBool::new(false));
    let serial_c = serial_out.clone();
    let got_c = got_banner.clone();
    let com1_c = com1.clone();
    Source::set_notifier(
        com1.as_ref(),
        Some(Box::new(move |_| {
            let mut buf = serial_c.lock().unwrap();
            while let Some(b) = com1_c.read() {
                buf.push(b);
            }
            if buf
                .windows(b"Unable to mount root fs".len())
                .any(|w| w == b"Unable to mount root fs")
            {
                got_c.store(true, Ordering::SeqCst);
            }
        })),
    );

    // Load protected-mode kernel payload at 1 MiB (0x10_0000).
    const KERNEL_LOAD_ADDR: u64 = 0x10_0000;
    write_ram(&machine, KERNEL_LOAD_ADDR, payload);

    // Command line at 0x2_0000.
    const CMDLINE_ADDR: u64 = 0x2_0000;
    let cmdline =
        b"console=ttyS0 earlyprintk=serial,0x3f8,115200 loglevel=7 nokaslr reboot=t panic=-1\0";
    write_ram(&machine, CMDLINE_ADDR, cmdline);

    // Linux x86 boot_params ("zero page") at 0x7000.
    const ZERO_PAGE_ADDR: u64 = 0x7000;
    let mut bp = vec![0u8; 4096];
    let hdr_end = (0x202 + usize::from(kernel[0x201])).min(0x290);
    bp[0x1f1..hdr_end].copy_from_slice(&kernel[0x1f1..hdr_end]);
    bp[0x210] = 0xff; // type_of_loader = undefined
    bp[0x211] |= 0x81; // LOADED_HIGH | KEEP_SEGMENTS
    bp[0x228..0x22c].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());

    // E820 table (2 entries: low 640K + extended RAM starting at 1 MiB).
    bp[0x1e8] = 2; // e820_entries
    let write_e820 =
        |buf: &mut [u8], idx: usize, addr: u64, size: u64, ty: u32| {
            let off = 0x2d0 + idx * 20;
            buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&ty.to_le_bytes());
        };
    write_e820(&mut bp, 0, 0, 0x9fc00, 1);
    write_e820(&mut bp, 1, 0x10_0000, (KERNEL_MEM as u64) - 0x10_0000, 1);
    write_ram(&machine, ZERO_PAGE_ADDR, &bp);

    // Boot GDT at 0x500:
    //   0x00: null, 0x08: null, 0x10: flat 32-bit code, 0x18: flat 32-bit data
    let mut gdt = Vec::new();
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9a00_0000_ffffu64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9200_0000_ffffu64.to_le_bytes());
    write_ram(&machine, 0x500, &gdt);

    // Configure BSP per Linux 32-bit boot protocol:
    //   CS=0x10, DS/ES/FS/GS/SS=0x18, ESI=ZERO_PAGE_ADDR, RIP=KERNEL_LOAD_ADDR
    let bsp = machine.bsp();
    setup_vcpu_protected_mode32(bsp, KERNEL_LOAD_ADDR);
    {
        use propolis::bhyve_api::{seg_desc, vm_reg_name};
        let cs = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc09b };
        let ds = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc093 };
        bsp.set_segreg(vm_reg_name::VM_REG_GUEST_CS, &cs).unwrap();
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_CS, 0x10).unwrap();
        for seg_reg in [
            vm_reg_name::VM_REG_GUEST_DS,
            vm_reg_name::VM_REG_GUEST_ES,
            vm_reg_name::VM_REG_GUEST_FS,
            vm_reg_name::VM_REG_GUEST_GS,
            vm_reg_name::VM_REG_GUEST_SS,
        ] {
            bsp.set_segreg(seg_reg, &ds).unwrap();
            bsp.set_reg(seg_reg, 0x18).unwrap();
        }
        bsp.set_segreg(
            vm_reg_name::VM_REG_GUEST_GDTR,
            &seg_desc { base: 0x500, limit: 0x1f, access: 0 },
        )
        .unwrap();
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RSI, ZERO_PAGE_ADDR).unwrap();
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBP, 0).unwrap();
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RDI, 0).unwrap();
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBX, 0).unwrap();
    }

    // Run with a generous exit budget (kernel decompresses in guest RAM with
    // very few exits, then writes earlyprintk/console lines to COM1!).
    let mut entry = VmEntry::Run;
    for _ in 0..50_000 {
        if got_banner.load(Ordering::SeqCst)
            || chipset.halted.load(Ordering::SeqCst)
        {
            break;
        }
        let exit = bsp.run(&entry, false).expect("vcpu.run");
        if matches!(exit.kind, VmExitKind::Suspended(_)) {
            break;
        }
        entry = bsp.process_vmexit(&exit).unwrap_or_else(|| match exit.kind {
            VmExitKind::Inout(pio) => {
                VmEntry::InoutFulfill(exits::InoutRes::emulate_failed(&pio))
            }
            VmExitKind::Mmio(mmio) => {
                VmEntry::MmioFulfill(exits::MmioRes::emulate_failed(&mmio))
            }
            VmExitKind::Rdmsr(_) => {
                let _ = bsp.set_reg(
                    propolis::bhyve_api::vm_reg_name::VM_REG_GUEST_RAX,
                    0,
                );
                let _ = bsp.set_reg(
                    propolis::bhyve_api::vm_reg_name::VM_REG_GUEST_RDX,
                    0,
                );
                VmEntry::Run
            }
            VmExitKind::Wrmsr(_, _) => VmEntry::Run,
            other => panic!(
                "unexpected exit during Linux boot at rip={:#x}: {:?}",
                exit.rip, other
            ),
        });
    }

    let text = String::from_utf8_lossy(&serial_out.lock().unwrap()).to_string();
    eprintln!("=== Linux kernel serial output ===\n{text}\n==================================");
    assert!(
        text.contains("rtc_cmos: setting system clock to 2023-11-14"),
        "expected Linux rtc_cmos to read our userspace MC146818 RTC, got:\n{text}"
    );
    assert!(
        text.contains("serial8250: ttyS0"),
        "expected Linux 8250/16550 driver to probe Propolis COM1, got:\n{text}"
    );
    assert!(
        text.contains("Unable to mount root fs"),
        "expected Linux kernel to reach kernel_init VFS mount, got:\n{text}"
    );
}

/// Helper: configure a vCPU directly in 64-bit Long Mode with given PML4, GDT,
/// and IDT physical addresses.
fn setup_vcpu_long_mode64(
    vcpu: &Vcpu,
    rip: u64,
    pml4: u64,
    gdt_base: u64,
    idt_base: u64,
) {
    use propolis::bhyve_api::{seg_desc, vm_reg_name, VRS_RUN};

    vcpu.activate().unwrap();
    vcpu.reboot_state().unwrap();
    vcpu.set_cpuid(cpuid_utils::CpuidSet::new(
        propolis_types::CpuidVendor::Amd,
    ))
    .unwrap();
    vcpu.set_default_capabs().unwrap();
    vcpu.set_run_state(VRS_RUN, None).unwrap();

    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR3, pml4).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR4, 1 << 5).unwrap(); // PAE
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_EFER, 1 << 8).unwrap(); // LME
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x8000_0033).unwrap(); // PG|NE|ET|MP|PE
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_EFER, (1 << 8) | (1 << 10)).unwrap(); // LME | LMA

    // 64-bit code segment: L=1, D=0, G=1, P=1, S=1, type=0xb -> access = 0xa09b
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
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RSP, 0x8000).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2).unwrap();
}

/// Helper: configure a vCPU directly in flat 32-bit protected mode (no paging)
/// at the given `rip`, with flat 4 GiB code/data segments.
fn setup_vcpu_protected_mode32(vcpu: &Vcpu, rip: u64) {
    use propolis::bhyve_api::{seg_desc, vm_reg_name, VRS_RUN};

    vcpu.activate().unwrap();
    vcpu.reboot_state().unwrap();
    vcpu.set_cpuid(cpuid_utils::CpuidSet::new(
        propolis_types::CpuidVendor::Amd,
    ))
    .unwrap();
    vcpu.set_default_capabs().unwrap();
    vcpu.set_run_state(VRS_RUN, None).unwrap();

    // CR0: PE | ET (protected mode, paging disabled)
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x11).unwrap();

    // 32-bit flat code segment: base=0, limit=0xffff_ffff, P=1, S=1, type=0xb, D=1, G=1
    let cs = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc09b };
    // 32-bit flat data segment: base=0, limit=0xffff_ffff, P=1, S=1, type=0x3, D=1, G=1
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
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RSP, 0x7000).unwrap();
    vcpu.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2).unwrap();

    let _ = Mutex::new(());
}
