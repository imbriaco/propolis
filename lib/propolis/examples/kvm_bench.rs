// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Direct-boot Linux KVM runner for Propolis benchmarking and validation.
//!
//! Boots an x86_64 Linux `bzImage` kernel (with optional initramfs, raw
//! VirtIO-Block disk, and Linux TAP VirtIO-Net device) using Propolis's full
//! I440FX/PIIX3 chipset, HPET, COM1 UART, PS/2 controller, FwCfg, and real
//! relocated ACPI tables.

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::{self, Write};
    use std::num::{NonZeroU16, NonZeroUsize};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use anyhow::{anyhow, bail, Context, Result};
    use propolis::block::{self, Backend};
    use propolis::chardev::Source;
    use propolis::common::{
        DeviceMetadataMap, GuestAddr, GuestRegion, Lifecycle, GB, MB,
    };
    use propolis::cpuid::{Specializer, TopoKind};
    use propolis::exits::{self, VmEntry, VmExitKind};
    use propolis::firmware::{acpi, smbios};
    use propolis::hw::bhyve::BhyveHpet;
    use propolis::hw::chipset::{i440fx, Chipset};
    use propolis::hw::ibmpc;
    use propolis::hw::pci;
    use propolis::hw::ps2::ctrl::PS2Ctrl;
    use propolis::hw::qemu::fwcfg::{self, Entry};
    use propolis::hw::uart::{LpcUart, LpcUartMetadata};
    use propolis::hw::virtio::{PciVirtioBlock, PciVirtioTap, VqSize};
    use propolis::intr_pins::FuncPin;
    use propolis::vcpu::Vcpu;
    use propolis::vmm::{self, Builder, CreateOpts, Machine};
    use slog::{Discard, Logger};
    use strum::IntoEnumIterator;

    const ROM_SIZE: usize = 64 * 1024;
    const ROM_BASE: usize = 0x1_0000_0000 - ROM_SIZE;
    const RSDP_GPA: u64 = 0x000e_0000;
    const ACPI_TABLES_SIZE: u64 = 0x0010_0000;

    const GDT_ADDR: u64 = 0x0500;
    const ZERO_PAGE_ADDR: u64 = 0x7000;
    const CMDLINE_ADDR: u64 = 0x0002_0000;
    const CMDLINE_MAX_LEN: usize = 0x0001_0000;
    const KERNEL_LOAD_ADDR: u64 = 0x0010_0000;

    const DEFAULT_CMDLINE: &str = "console=ttyS0 quiet";
    const DEFAULT_CPUS: u8 = 2;
    const DEFAULT_MEMORY_MIB: usize = 512;
    const DEFAULT_MAC: [u8; 6] = [0x02, 0x50, 0x52, 0x4f, 0x50, 0x01];
    const DEFAULT_QUEUE_SIZE: u16 = 256;
    const MIN_MEMORY_MIB: usize = 32;

    struct Args {
        kernel: PathBuf,
        initramfs: Option<PathBuf>,
        cmdline: String,
        cpus: u8,
        memory_mib: usize,
        disk: Option<PathBuf>,
        tap: Option<String>,
        mac: [u8; 6],
        queue_size: u16,
        serial_out: Option<PathBuf>,
        timing: bool,
    }

    fn print_usage() {
        eprintln!(
            "Usage: kvm_bench --kernel <path> [OPTIONS]\n\
             \n\
             Options:\n\
               --kernel <path>          Path to x86_64 bzImage kernel (required)\n\
               --initramfs <path>       Optional cpio initramfs image\n\
               --cmdline <string>       Kernel command line (default: \"{DEFAULT_CMDLINE}\")\n\
               --cpus <u8>              Number of vCPUs (default: {DEFAULT_CPUS})\n\
               --memory-mib <usize>     Guest RAM in MiB (default: {DEFAULT_MEMORY_MIB})\n\
               --disk <path>            Optional raw disk image (VirtIO-Block at 0:4.0)\n\
               --tap <ifname>           Optional Linux TAP interface (VirtIO-Net at 0:7.0)\n\
               --mac <xx:xx:xx:xx:xx:xx> Guest MAC address (default: 02:50:52:4f:50:01)\n\
               --queue-size <u16>       VirtIO queue size (default: {DEFAULT_QUEUE_SIZE})\n\
               --serial-out <path>      Optional file to mirror COM1 output\n\
               -h, --help               Show this help message"
        );
    }

    fn parse_mac(s: &str) -> Result<[u8; 6]> {
        let mut mac = [0u8; 6];
        let mut parts = s.split(':');
        for byte in &mut mac {
            let part = parts
                .next()
                .ok_or_else(|| anyhow!("invalid MAC address: {s}"))?;
            if part.len() != 2 {
                bail!("invalid MAC address octet `{part}` in `{s}`");
            }
            *byte = u8::from_str_radix(part, 16)
                .with_context(|| format!("invalid hex in MAC address `{s}`"))?;
        }
        if parts.next().is_some() {
            bail!("invalid MAC address (too many octets): {s}");
        }
        Ok(mac)
    }

    fn parse_args() -> Result<Option<Args>> {
        let mut kernel: Option<PathBuf> = None;
        let mut initramfs: Option<PathBuf> = None;
        let mut cmdline = DEFAULT_CMDLINE.to_string();
        let mut cpus = DEFAULT_CPUS;
        let mut memory_mib = DEFAULT_MEMORY_MIB;
        let mut disk: Option<PathBuf> = None;
        let mut tap: Option<String> = None;
        let mut mac = DEFAULT_MAC;
        let mut queue_size = DEFAULT_QUEUE_SIZE;
        let mut serial_out: Option<PathBuf> = None;
        let mut timing = false;

        let mut iter = std::env::args().skip(1);
        while let Some(arg) = iter.next() {
            if arg == "-h" || arg == "--help" {
                print_usage();
                return Ok(None);
            }

            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (arg.as_str(), None),
            };

            let next_val = |flag: &str,
                            inline: Option<String>,
                            iter: &mut std::iter::Skip<std::env::Args>|
             -> Result<String> {
                match inline {
                    Some(v) => Ok(v),
                    None => iter
                        .next()
                        .ok_or_else(|| anyhow!("missing value for `{flag}`")),
                }
            };

            match flag {
                "--kernel" => {
                    kernel = Some(PathBuf::from(next_val(
                        flag, inline_val, &mut iter,
                    )?));
                }
                "--initramfs" => {
                    initramfs = Some(PathBuf::from(next_val(
                        flag, inline_val, &mut iter,
                    )?));
                }
                "--cmdline" => {
                    cmdline = next_val(flag, inline_val, &mut iter)?;
                }
                "--cpus" => {
                    let v = next_val(flag, inline_val, &mut iter)?;
                    cpus = v
                        .parse()
                        .with_context(|| format!("invalid --cpus `{v}`"))?;
                }
                "--memory-mib" => {
                    let v = next_val(flag, inline_val, &mut iter)?;
                    memory_mib = v.parse().with_context(|| {
                        format!("invalid --memory-mib `{v}`")
                    })?;
                }
                "--disk" => {
                    disk = Some(PathBuf::from(next_val(
                        flag, inline_val, &mut iter,
                    )?));
                }
                "--tap" => {
                    tap = Some(next_val(flag, inline_val, &mut iter)?);
                }
                "--mac" => {
                    let v = next_val(flag, inline_val, &mut iter)?;
                    mac = parse_mac(&v)?;
                }
                "--queue-size" => {
                    let v = next_val(flag, inline_val, &mut iter)?;
                    queue_size = v.parse().with_context(|| {
                        format!("invalid --queue-size `{v}`")
                    })?;
                }
                "--serial-out" => {
                    serial_out = Some(PathBuf::from(next_val(
                        flag, inline_val, &mut iter,
                    )?));
                }
                "--timing" => {
                    timing = true;
                }
                other => {
                    bail!("unknown argument `{other}` (use --help for usage)");
                }
            }
        }

        let kernel =
            kernel.ok_or_else(|| anyhow!("--kernel <path> is required"))?;
        if cpus == 0 {
            bail!("--cpus must be at least 1");
        }
        if memory_mib < MIN_MEMORY_MIB {
            bail!("--memory-mib must be at least {MIN_MEMORY_MIB}");
        }
        VqSize::try_from(queue_size)
            .map_err(|e| anyhow!("invalid --queue-size {queue_size}: {e}"))?;

        Ok(Some(Args {
            kernel,
            initramfs,
            cmdline,
            cpus,
            memory_mib,
            disk,
            tap,
            mac,
            queue_size,
            serial_out,
            timing,
        }))
    }

    struct StopSignal {
        flag: AtomicBool,
        lock: Mutex<bool>,
        cv: Condvar,
    }

    impl StopSignal {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                flag: AtomicBool::new(false),
                lock: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn is_stopped(&self) -> bool {
            self.flag.load(Ordering::Acquire)
        }

        fn trigger(&self) {
            if !self.flag.swap(true, Ordering::SeqCst) {
                let mut stopped = self.lock.lock().unwrap();
                *stopped = true;
                self.cv.notify_all();
            }
        }

        fn wait(&self) {
            let mut stopped = self.lock.lock().unwrap();
            while !*stopped {
                stopped = self.cv.wait(stopped).unwrap();
            }
        }
    }

    struct SerialSink {
        mirror: Option<File>,
    }

    impl SerialSink {
        fn write_bytes(&mut self, bytes: &[u8]) {
            if bytes.is_empty() {
                return;
            }
            let mut out = io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
            if let Some(file) = self.mirror.as_mut() {
                let _ = file.write_all(bytes);
                let _ = file.flush();
            }
        }
    }

    fn drain_uart(uart: &LpcUart, sink: &Mutex<SerialSink>) {
        let mut buf = [0u8; 256];
        loop {
            let mut n = 0;
            while n < buf.len() {
                match uart.read() {
                    Some(b) => {
                        buf[n] = b;
                        n += 1;
                    }
                    None => break,
                }
            }
            if n == 0 {
                break;
            }
            sink.lock().unwrap().write_bytes(&buf[..n]);
        }
    }

    fn write_ram(machine: &Machine, gpa: u64, data: &[u8]) -> Result<()> {
        let mem = machine
            .acc_mem
            .access()
            .ok_or_else(|| anyhow!("guest memory accessor unavailable"))?;
        let sub = mem
            .writable_region(&GuestRegion(GuestAddr(gpa), data.len()))
            .ok_or_else(|| {
                anyhow!(
                    "guest memory region {:#x}..{:#x} is not writable",
                    gpa,
                    gpa.saturating_add(data.len() as u64)
                )
            })?;
        let written = sub
            .write_bytes(data)
            .with_context(|| format!("short write to guest RAM at {gpa:#x}"))?;
        if written != data.len() {
            bail!(
                "short write to guest RAM at {gpa:#x}: {written}/{}",
                data.len()
            );
        }
        Ok(())
    }

    /// Relocate Propolis's generated ACPI tables (`etc/acpi/tables`,
    /// `etc/acpi/rsdp`) by executing the QEMU `TableLoader` command stream
    /// produced by `fwcfg::formats::AcpiTablesBuilder`.
    fn relocate_and_install_acpi(
        machine: &Machine,
        acpi_tables_gpa: u64,
        tables_entry: &Entry,
        rsdp_entry: &Entry,
        loader_entry: &Entry,
    ) -> Result<()> {
        let Entry::Bytes(tables_bytes) = tables_entry else {
            bail!("expected Entry::Bytes for etc/acpi/tables");
        };
        let Entry::Bytes(rsdp_bytes) = rsdp_entry else {
            bail!("expected Entry::Bytes for etc/acpi/rsdp");
        };
        let Entry::Bytes(loader_bytes) = loader_entry else {
            bail!("expected Entry::Bytes for etc/table-loader");
        };

        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        files.insert("etc/acpi/tables".to_string(), tables_bytes.clone());
        files.insert("etc/acpi/rsdp".to_string(), rsdp_bytes.clone());

        let mut gpas: BTreeMap<String, u64> = BTreeMap::new();

        let parse_cstr = |slice: &[u8]| -> String {
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            String::from_utf8_lossy(&slice[..end]).into_owned()
        };

        const CMD_SIZE: usize = 128;
        const FILESZ: usize = 56;
        if loader_bytes.len() % CMD_SIZE != 0 {
            bail!("malformed ACPI table-loader stream");
        }

        for cmd in loader_bytes.chunks_exact(CMD_SIZE) {
            let cmd_type = u32::from_le_bytes(cmd[0..4].try_into().unwrap());
            match cmd_type {
                // Allocate
                1 => {
                    let file = parse_cstr(&cmd[4..4 + FILESZ]);
                    let align = u32::from_le_bytes(
                        cmd[4 + FILESZ..4 + FILESZ + 4].try_into().unwrap(),
                    ) as u64;
                    let zone = cmd[4 + FILESZ + 4];
                    let gpa = match zone {
                        // AllocZone::High
                        1 => acpi_tables_gpa,
                        // AllocZone::FSeg
                        2 => RSDP_GPA,
                        other => bail!("unexpected TableLoader zone {other}"),
                    };
                    if gpa % align.max(1) != 0 {
                        bail!(
                            "ACPI allocation {file} at {gpa:#x} not aligned \
                             to {align}"
                        );
                    }
                    gpas.insert(file, gpa);
                }
                // AddPointer
                2 => {
                    let dest_file = parse_cstr(&cmd[4..4 + FILESZ]);
                    let src_file = parse_cstr(&cmd[4 + FILESZ..4 + 2 * FILESZ]);
                    let offset = u32::from_le_bytes(
                        cmd[4 + 2 * FILESZ..4 + 2 * FILESZ + 4]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    let size = cmd[4 + 2 * FILESZ + 4] as usize;
                    let src_gpa = *gpas.get(&src_file).ok_or_else(|| {
                        anyhow!("ACPI src_file `{src_file}` not allocated")
                    })?;
                    let buf = files.get_mut(&dest_file).ok_or_else(|| {
                        anyhow!("ACPI dest_file `{dest_file}` missing")
                    })?;
                    match size {
                        4 => {
                            let cur = u32::from_le_bytes(
                                buf[offset..offset + 4].try_into().unwrap(),
                            );
                            let patched = cur.wrapping_add(src_gpa as u32);
                            buf[offset..offset + 4]
                                .copy_from_slice(&patched.to_le_bytes());
                        }
                        8 => {
                            let cur = u64::from_le_bytes(
                                buf[offset..offset + 8].try_into().unwrap(),
                            );
                            let patched = cur.wrapping_add(src_gpa);
                            buf[offset..offset + 8]
                                .copy_from_slice(&patched.to_le_bytes());
                        }
                        other => {
                            bail!("unexpected ACPI AddPointer size {other}");
                        }
                    }
                }
                // AddChecksum
                3 => {
                    let file = parse_cstr(&cmd[4..4 + FILESZ]);
                    let result_offset = u32::from_le_bytes(
                        cmd[4 + FILESZ..4 + FILESZ + 4].try_into().unwrap(),
                    ) as usize;
                    let start = u32::from_le_bytes(
                        cmd[4 + FILESZ + 4..4 + FILESZ + 8].try_into().unwrap(),
                    ) as usize;
                    let length = u32::from_le_bytes(
                        cmd[4 + FILESZ + 8..4 + FILESZ + 12]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    let buf = files.get_mut(&file).ok_or_else(|| {
                        anyhow!("ACPI checksum file `{file}` missing")
                    })?;
                    let sum = buf[start..start + length]
                        .iter()
                        .fold(0u8, |acc, &b| acc.wrapping_add(b));
                    buf[result_offset] = buf[result_offset].wrapping_sub(sum);
                }
                other => bail!("unexpected ACPI TableLoader command {other}"),
            }
        }

        let tables = files.get("etc/acpi/tables").unwrap();
        let rsdp = files.get("etc/acpi/rsdp").unwrap();
        if (tables.len() as u64) > ACPI_TABLES_SIZE {
            bail!(
                "ACPI tables blob ({} bytes) exceeds reserved {ACPI_TABLES_SIZE} bytes",
                tables.len()
            );
        }
        write_ram(machine, *gpas.get("etc/acpi/tables").unwrap(), tables)?;
        write_ram(machine, *gpas.get("etc/acpi/rsdp").unwrap(), rsdp)?;
        Ok(())
    }

    fn setup_bsp_linux_boot(
        bsp: &Vcpu,
        kernel_load_addr: u64,
        zero_page_addr: u64,
        gdt_addr: u64,
    ) -> Result<()> {
        use propolis::bhyve_api::{seg_desc, vm_reg_name, VRS_RUN};

        bsp.set_run_state(VRS_RUN, None)?;
        // CR0: PE | ET (32-bit protected mode, paging disabled)
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x11)?;

        let cs = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc09b };
        let ds = seg_desc { base: 0, limit: 0xffff_ffff, access: 0xc093 };
        bsp.set_segreg(vm_reg_name::VM_REG_GUEST_CS, &cs)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_CS, 0x10)?;
        for seg_reg in [
            vm_reg_name::VM_REG_GUEST_DS,
            vm_reg_name::VM_REG_GUEST_ES,
            vm_reg_name::VM_REG_GUEST_FS,
            vm_reg_name::VM_REG_GUEST_GS,
            vm_reg_name::VM_REG_GUEST_SS,
        ] {
            bsp.set_segreg(seg_reg, &ds)?;
            bsp.set_reg(seg_reg, 0x18)?;
        }
        bsp.set_segreg(
            vm_reg_name::VM_REG_GUEST_GDTR,
            &seg_desc { base: gdt_addr, limit: 0x1f, access: 0 },
        )?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RIP, kernel_load_addr)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RSP, ZERO_PAGE_ADDR)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RSI, zero_page_addr)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBP, 0)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RDI, 0)?;
        bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBX, 0)?;
        Ok(())
    }

    #[derive(Default)]
    struct ExitStats {
        pio: AtomicU64,
        mmio: AtomicU64,
        rdmsr: AtomicU64,
        wrmsr: AtomicU64,
        bogus: AtomicU64,
        other: AtomicU64,
    }

    fn run_vcpu_loop(
        vcpu: Arc<Vcpu>,
        stop: Arc<StopSignal>,
        stats: Arc<ExitStats>,
    ) {
        let mut entry = VmEntry::Run;
        while !stop.is_stopped() {
            let exit = match vcpu.run(&entry, false) {
                Ok(exit) => exit,
                Err(err) => {
                    if !stop.is_stopped() {
                        eprintln!("vcpu {} run error: {err}", vcpu.id);
                        stop.trigger();
                    }
                    break;
                }
            };

            match &exit.kind {
                VmExitKind::Inout(_) => {
                    stats.pio.fetch_add(1, Ordering::Relaxed);
                }
                VmExitKind::Mmio(_) => {
                    stats.mmio.fetch_add(1, Ordering::Relaxed);
                }
                VmExitKind::Rdmsr(_) => {
                    stats.rdmsr.fetch_add(1, Ordering::Relaxed);
                }
                VmExitKind::Wrmsr(_, _) => {
                    stats.wrmsr.fetch_add(1, Ordering::Relaxed);
                }
                VmExitKind::Bogus => {
                    stats.bogus.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    stats.other.fetch_add(1, Ordering::Relaxed);
                }
            }

            if let VmExitKind::Suspended(detail) = exit.kind {
                match detail.kind {
                    exits::Suspend::Halt
                    | exits::Suspend::Reset
                    | exits::Suspend::TripleFault(_) => {
                        stop.trigger();
                        break;
                    }
                }
            }

            entry =
                vcpu.process_vmexit(&exit).unwrap_or_else(|| match exit.kind {
                    VmExitKind::Bogus => VmEntry::Run,
                    VmExitKind::Inout(pio) => VmEntry::InoutFulfill(
                        exits::InoutRes::emulate_failed(&pio),
                    ),
                    VmExitKind::Mmio(mmio) => VmEntry::MmioFulfill(
                        exits::MmioRes::emulate_failed(&mmio),
                    ),
                    VmExitKind::Rdmsr(_) => {
                        let _ = vcpu.set_reg(
                            propolis::bhyve_api::vm_reg_name::VM_REG_GUEST_RAX,
                            0,
                        );
                        let _ = vcpu.set_reg(
                            propolis::bhyve_api::vm_reg_name::VM_REG_GUEST_RDX,
                            0,
                        );
                        VmEntry::Run
                    }
                    VmExitKind::Wrmsr(_, _) => VmEntry::Run,
                    other => {
                        eprintln!(
                            "vcpu {} unhandled VM exit at rip={:#x}: {:?}",
                            vcpu.id, exit.rip, other
                        );
                        stop.trigger();
                        VmEntry::Run
                    }
                });
        }
    }

    pub fn run() -> Result<()> {
        let Some(args) = parse_args()? else {
            return Ok(());
        };

        let kernel = std::fs::read(&args.kernel).with_context(|| {
            format!("failed to read kernel {}", args.kernel.display())
        })?;
        if kernel.len() < 0x264 || &kernel[0x202..0x206] != b"HdrS" {
            bail!("{} is not a valid Linux x86 bzImage", args.kernel.display());
        }
        let setup_sects = match kernel[0x1f1] {
            0 => 4usize,
            n => usize::from(n),
        };
        let payload_off = (setup_sects + 1) * 512;
        if payload_off >= kernel.len() {
            bail!("bzImage payload offset {payload_off:#x} exceeds file size");
        }
        let payload = &kernel[payload_off..];
        let boot_proto =
            u16::from_le_bytes(kernel[0x206..0x208].try_into().unwrap());
        let init_size = if boot_proto >= 0x020a {
            u32::from_le_bytes(kernel[0x260..0x264].try_into().unwrap()) as u64
        } else {
            (payload.len() as u64).saturating_mul(4)
        };
        let initrd_addr_max = if boot_proto >= 0x0203 {
            let raw =
                u32::from_le_bytes(kernel[0x22c..0x230].try_into().unwrap())
                    as u64;
            if raw == 0 {
                0x37ff_ffff
            } else {
                raw
            }
        } else {
            0x37ff_ffff
        };

        let t0 = Instant::now();
        let mark = |label: &str| {
            if args.timing {
                eprintln!(
                    "[timing {:6.1}ms] {label}",
                    t0.elapsed().as_secs_f64() * 1000.0
                );
            }
        };

        let initrd = match &args.initramfs {
            Some(path) => Some(std::fs::read(path).with_context(|| {
                format!("failed to read initramfs {}", path.display())
            })?),
            None => None,
        };

        if args.cmdline.len() + 1 > CMDLINE_MAX_LEN {
            bail!("--cmdline exceeds {CMDLINE_MAX_LEN} bytes");
        }

        let mirror_file = match &args.serial_out {
            Some(path) => Some(File::create(path).with_context(|| {
                format!("failed to create serial log {}", path.display())
            })?),
            None => None,
        };

        let mem_bytes = args
            .memory_mib
            .checked_mul(MB)
            .ok_or_else(|| anyhow!("--memory-mib overflows usize"))?;
        let lowmem = mem_bytes.min(3 * GB);
        let highmem = mem_bytes.saturating_sub(3 * GB);
        let acpi_tables_gpa = (lowmem as u64) - ACPI_TABLES_SIZE;
        let highmem_start: usize = 0x1_0000_0000;
        let dev64_start = highmem_start
            .checked_add(highmem)
            .ok_or_else(|| anyhow!("highmem overflows address space"))?;
        if dev64_start >= vmm::MAX_PHYSMEM {
            bail!("--memory-mib exceeds Propolis maximum physical memory");
        }

        // Single-threaded tokio runtime for async block backend lifecycle.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("failed to build tokio runtime")?;
        let _rt_guard = rt.enter();

        let log = Logger::root(Discard, slog::o!());

        let mut builder = Builder::new("kvm-bench", CreateOpts::default())
            .context("failed to create KVM VM")?
            .max_cpus(u16::from(args.cpus))?
            .add_mem_region(0, lowmem, "lowmem")?
            .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")?
            .add_mmio_region(0xc000_0000, 0x2000_0000, "dev32")?
            .add_mmio_region(0xe000_0000, 0x1000_0000, "pcicfg")?;
        if highmem > 0 {
            builder =
                builder.add_mem_region(highmem_start, highmem, "highmem")?;
        }
        let machine = builder
            .add_mmio_region(
                dev64_start,
                vmm::MAX_PHYSMEM - dev64_start,
                "dev64",
            )?
            .finalize()
            .context("failed to finalize KVM machine")?;
        mark("machine finalize");

        // Chipset: I440FX host bridge + PIIX3 LPC & PM.
        let stop = StopSignal::new();
        let stop_power = stop.clone();
        let power_pin = Arc::new(FuncPin::new(Box::new(move |rising| {
            if rising {
                stop_power.trigger();
            }
        })));
        let stop_reset = stop.clone();
        let reset_pin = Arc::new(FuncPin::new(Box::new(move |rising| {
            if rising {
                stop_reset.trigger();
            }
        })));

        let pci_topo = pci::topology::Builder::new()
            .finish(&machine)
            .context("failed to build PCI topology")?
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
            log.clone(),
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

        hb.attach(&machine);
        lpc.attach(&machine.bus_pio);
        pm.attach(&machine.bus_pio);

        lpc.rtc.memsize_to_nvram(lowmem as u32, highmem as u64)?;
        let now =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        lpc.rtc.set_time(now)?;

        let hpet = BhyveHpet::create(machine.hdl.clone());

        // COM1 UART streaming directly to stdout (and optional mirror file).
        let com1 = LpcUart::new(lpc.irq_pin(ibmpc::IRQ_COM1).unwrap());
        com1.set_autodiscard(false);
        com1.attach(&machine.bus_pio, ibmpc::PORT_COM1);

        let serial_sink =
            Arc::new(Mutex::new(SerialSink { mirror: mirror_file }));
        let serial_sink_c = serial_sink.clone();
        let com1_c = com1.clone();
        Source::set_notifier(
            com1.as_ref(),
            Some(Box::new(move |_| {
                drain_uart(&com1_c, &serial_sink_c);
            })),
        );

        // PS/2 controller.
        let ps2 = PS2Ctrl::create();
        ps2.attach(
            &machine.bus_pio,
            lpc.irq_pin(ibmpc::IRQ_PS2_PRI).unwrap(),
            lpc.irq_pin(ibmpc::IRQ_PS2_AUX).unwrap(),
            hb.reset_pin(),
        );

        // Optional VirtIO-Block disk at BDF 0:4.0.
        let disk_dev = match &args.disk {
            Some(disk_path) => {
                let backend = block::FileBackend::create(
                    disk_path,
                    block::BackendOpts {
                        block_size: Some(512),
                        read_only: None,
                        skip_flush: Some(false),
                    },
                    NonZeroUsize::new(4).unwrap(),
                    log.clone(),
                )
                .with_context(|| {
                    format!("failed to open disk image {}", disk_path.display())
                })?;
                let vioblk = PciVirtioBlock::new(args.queue_size);
                block::attach(&vioblk.block_attach, backend.attachment())
                    .context("failed to attach VirtIO-Block backend")?;
                let bdf = pci::Bdf::new(0, 4, 0).unwrap();
                hb.pci_attach(bdf, vioblk.clone(), lpc.route_lintr(bdf));
                Some((vioblk, backend))
            }
            None => None,
        };

        // Optional VirtIO-Net TAP device at BDF 0:7.0.
        let tap_dev = match &args.tap {
            Some(ifname) => {
                let tap = PciVirtioTap::new(
                    ifname,
                    args.mac,
                    args.queue_size,
                    log.clone(),
                )
                .with_context(|| {
                    format!("failed to attach TAP interface `{ifname}`")
                })?;
                let bdf = pci::Bdf::new(0, 7, 0).unwrap();
                hb.pci_attach(bdf, tap.clone(), lpc.route_lintr(bdf));
                Some(tap)
            }
            None => None,
        };

        // Generate and relocate real Propolis ACPI tables.
        let mut dev_meta = DeviceMetadataMap::new();
        dev_meta.insert(
            &com1,
            Box::new(LpcUartMetadata::new(
                1,
                ibmpc::PORT_COM1,
                ibmpc::IRQ_COM1,
            )),
        );
        let dsdt_generators: Vec<&dyn acpi::DsdtGenerator> =
            [com1.as_dsdt_generator(), ps2.as_dsdt_generator()]
                .into_iter()
                .flatten()
                .collect();
        let vcpu_ids = machine.vcpu_ids();
        let acpi_cfg = fwcfg::formats::AcpiConfig {
            acpi_variant: acpi::AcpiVariant::V0,
            vcpu_ids: &vcpu_ids,
            pci_window_32: fwcfg::formats::PciWindow::new(
                0xc000_0000,
                0xdfff_ffff,
            )
            .unwrap(),
            pci_window_64: fwcfg::formats::PciWindow::empty(),
            dsdt_generators: &dsdt_generators,
            device_metadata: &dev_meta,
        };
        let acpi_tables =
            fwcfg::formats::AcpiTablesBuilder::new(&acpi_cfg).build();
        relocate_and_install_acpi(
            &machine,
            acpi_tables_gpa,
            &acpi_tables.tables,
            &acpi_tables.rsdp,
            &acpi_tables.table_loader,
        )?;

        // Populate FwCfg with SMP count, SMBIOS, E820, and ACPI tables.
        let fwcfg = fwcfg::FwCfg::new();
        fwcfg
            .insert_legacy(
                fwcfg::LegacyId::SmpCpuCount,
                Entry::fixed_u32(u32::from(args.cpus)),
            )
            .map_err(|e| anyhow!("fwcfg SmpCpuCount insert failed: {e:?}"))?;
        let mut smb_tables = smbios::Tables::new(0x7f00.into());
        smb_tables
            .add(
                0x0000.into(),
                &smbios::table::Type0 {
                    vendor: "Oxide".try_into().unwrap(),
                    bios_version: "propolis-kvm".try_into().unwrap(),
                    ..Default::default()
                },
            )
            .unwrap();
        smb_tables
            .add(
                0x0100.into(),
                &smbios::table::Type1 {
                    manufacturer: "Oxide".try_into().unwrap(),
                    product_name: "OxVM".try_into().unwrap(),
                    ..Default::default()
                },
            )
            .unwrap();
        let smbios::TableBytes { entry_point, structure_table } =
            smb_tables.commit();
        fwcfg
            .insert_named(
                "etc/smbios/smbios-tables",
                Entry::Bytes(structure_table),
            )
            .map_err(|e| anyhow!("fwcfg smbios-tables insert failed: {e:?}"))?;
        fwcfg
            .insert_named("etc/smbios/smbios-anchor", Entry::Bytes(entry_point))
            .map_err(|e| anyhow!("fwcfg smbios-anchor insert failed: {e:?}"))?;
        let mut e820_fwcfg = fwcfg::formats::E820Table::new();
        e820_fwcfg.add_mem(0, lowmem as u64);
        if highmem > 0 {
            e820_fwcfg.add_mem(highmem_start as u64, highmem as u64);
        }
        fwcfg
            .insert_named("etc/e820", e820_fwcfg.finish())
            .map_err(|e| anyhow!("fwcfg e820 insert failed: {e:?}"))?;
        fwcfg
            .insert_named("etc/acpi/tables", acpi_tables.tables)
            .map_err(|e| anyhow!("fwcfg acpi tables insert failed: {e:?}"))?;
        fwcfg
            .insert_named("etc/acpi/rsdp", acpi_tables.rsdp)
            .map_err(|e| anyhow!("fwcfg acpi rsdp insert failed: {e:?}"))?;
        fwcfg
            .insert_named("etc/table-loader", acpi_tables.table_loader)
            .map_err(|e| anyhow!("fwcfg table-loader insert failed: {e:?}"))?;
        fwcfg.attach(&machine.bus_pio, &machine.acc_mem);

        // Start devices and backends.
        hb.start()?;
        lpc.start()?;
        pm.start()?;
        hpet.start()?;
        ps2.start()?;
        if let Some((ref vioblk, ref backend)) = disk_dev {
            vioblk.start()?;
            rt.block_on(Backend::start(backend.as_ref()))
                .context("failed to start VirtIO-Block backend")?;
        }
        if let Some(ref tap) = tap_dev {
            tap.start().context("failed to start VirtIO-Net TAP device")?;
        }

        // Emulate firmware ACPI handoff by enabling SCI_EN in PIIX3 PM1a_CNT.
        machine
            .bus_pio
            .handle_out(0xb004, 2, 1)
            .map_err(|_| anyhow!("failed to enable SCI_EN in PM1a_CNT"))?;

        // Load kernel payload at 1 MiB.
        let kernel_end = KERNEL_LOAD_ADDR
            .checked_add(payload.len() as u64)
            .ok_or_else(|| anyhow!("kernel payload size overflow"))?;
        if kernel_end > acpi_tables_gpa {
            bail!(
                "kernel payload ({KERNEL_LOAD_ADDR:#x}..{kernel_end:#x}) \
                 overlaps ACPI tables at {acpi_tables_gpa:#x}"
            );
        }
        write_ram(&machine, KERNEL_LOAD_ADDR, payload)?;
        mark("write_ram kernel");

        // Load optional initramfs near the top of lowmem (page-aligned below
        // ACPI tables and `initrd_addr_max`), safely above kernel `pref_address
        // + init_size` even when KASLR relocates the kernel.
        let initrd_placement = if let Some(ref initrd_bytes) = initrd {
            let min_addr =
                (KERNEL_LOAD_ADDR + init_size + 0x000f_ffff) & !0x000f_ffff;
            let max_end =
                acpi_tables_gpa.min(initrd_addr_max.saturating_add(1));
            let initrd_len = initrd_bytes.len() as u64;
            let initrd_addr = max_end
                .checked_sub(initrd_len)
                .map(|a| a & !0xfff)
                .ok_or_else(|| anyhow!("initramfs larger than low memory"))?;
            if initrd_addr < min_addr {
                bail!(
                    "initramfs ({initrd_addr:#x}..{max_end:#x}) overlaps \
                     kernel init region ending at {min_addr:#x}"
                );
            }
            write_ram(&machine, initrd_addr, initrd_bytes)?;
            Some((initrd_addr as u32, initrd_bytes.len() as u32))
        } else {
            None
        };

        // Write NUL-terminated kernel command line.
        let mut cmdline_bytes = args.cmdline.into_bytes();
        cmdline_bytes.push(0);
        write_ram(&machine, CMDLINE_ADDR, &cmdline_bytes)?;

        // Populate Linux x86 boot_params ("zero page").
        let mut bp = vec![0u8; 4096];
        let hdr_end =
            (0x202 + usize::from(kernel[0x201])).min(0x2d0).min(kernel.len());
        bp[0x1f1..hdr_end].copy_from_slice(&kernel[0x1f1..hdr_end]);
        bp[0x070..0x078].copy_from_slice(&RSDP_GPA.to_le_bytes());
        bp[0x210] = 0xff; // type_of_loader = undefined
        bp[0x211] |= 0x81; // LOADED_HIGH | KEEP_SEGMENTS
        match initrd_placement {
            Some((addr, len)) => {
                bp[0x218..0x21c].copy_from_slice(&addr.to_le_bytes());
                bp[0x21c..0x220].copy_from_slice(&len.to_le_bytes());
            }
            None => {
                bp[0x218..0x220].fill(0);
            }
        }
        bp[0x228..0x22c].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());

        // Populate E820 table in boot_params.
        let write_e820 =
            |buf: &mut [u8], idx: usize, addr: u64, size: u64, ty: u32| {
                let off = 0x2d0 + idx * 20;
                buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
                buf[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
                buf[off + 16..off + 20].copy_from_slice(&ty.to_le_bytes());
            };
        write_e820(&mut bp, 0, 0, 0x0009_fc00, 1);
        write_e820(&mut bp, 1, 0x0009_fc00, 0x0400, 2);
        write_e820(&mut bp, 2, 0x000e_0000, 0x0002_0000, 2);
        write_e820(&mut bp, 3, 0x0010_0000, acpi_tables_gpa - 0x0010_0000, 1);
        write_e820(&mut bp, 4, acpi_tables_gpa, ACPI_TABLES_SIZE, 3);
        let e820_count = if highmem > 0 {
            write_e820(&mut bp, 5, highmem_start as u64, highmem as u64, 1);
            6u8
        } else {
            5u8
        };
        bp[0x1e8] = e820_count;
        write_ram(&machine, ZERO_PAGE_ADDR, &bp)?;

        // Flat 32-bit boot GDT at 0x500.
        let mut gdt = Vec::with_capacity(32);
        gdt.extend_from_slice(&0u64.to_le_bytes());
        gdt.extend_from_slice(&0u64.to_le_bytes());
        gdt.extend_from_slice(&0x00cf_9a00_0000_ffffu64.to_le_bytes());
        gdt.extend_from_slice(&0x00cf_9200_0000_ffffu64.to_le_bytes());
        write_ram(&machine, GDT_ADDR, &gdt)?;

        // Configure vCPUs with real host KVM CPUID + Propolis Specializer.
        machine.vcpu_x86_setup()?;
        let mut base_profile = cpuid_utils::host::query_complete(
            cpuid_utils::host::CpuidSource::BhyveDefault,
        )
        .context("failed to query host KVM CPUID")?;
        machine
            .guest_hv_interface
            .add_cpuid(&mut base_profile)
            .context("failed to add hypervisor CPUID leaves")?;

        let max_vcpuid = machine.max_vcpu_id();
        let num_vcpus = NonZeroU16::new(u16::from(args.cpus)).unwrap();
        for vcpu in machine.vcpus() {
            let vcpu_profile = Specializer::new(num_vcpus)
                .with_vcpuid(vcpu.id)
                .with_max_vcpuid(max_vcpuid)
                .clear_cpu_topo(TopoKind::iter())
                .with_cpu_topo(false, TopoKind::supported())
                .execute(base_profile.clone())
                .context("failed to specialize vCPU CPUID profile")?;
            vcpu.set_cpuid(vcpu_profile)?;
            vcpu.set_default_capabs()?;
        }

        setup_bsp_linux_boot(
            machine.bsp(),
            KERNEL_LOAD_ADDR,
            ZERO_PAGE_ADDR,
            GDT_ADDR,
        )?;
        mark("vcpus ready, entering KVM_RUN");

        // Run all vCPU threads concurrently until shutdown.
        let vcpus: Vec<Arc<Vcpu>> =
            machine.vcpus().into_iter().cloned().collect();
        let exit_stats = Arc::new(ExitStats::default());
        let mut vcpu_threads = Vec::with_capacity(vcpus.len());
        for vcpu in vcpus.iter().cloned() {
            let stop_c = stop.clone();
            let stats_c = exit_stats.clone();
            let name = format!("vcpu-{}", vcpu.id);
            let handle = std::thread::Builder::new()
                .name(name)
                .spawn(move || run_vcpu_loop(vcpu, stop_c, stats_c))
                .context("failed to spawn vCPU thread")?;
            vcpu_threads.push(handle);
        }

        stop.wait();
        if args.timing {
            eprintln!(
                "[exits] pio={} mmio={} rdmsr={} wrmsr={} bogus={} other={}",
                exit_stats.pio.load(Ordering::Relaxed),
                exit_stats.mmio.load(Ordering::Relaxed),
                exit_stats.rdmsr.load(Ordering::Relaxed),
                exit_stats.wrmsr.load(Ordering::Relaxed),
                exit_stats.bogus.load(Ordering::Relaxed),
                exit_stats.other.load(Ordering::Relaxed),
            );
        }
        for vcpu in &vcpus {
            let _ = vcpu.barrier();
        }
        for handle in vcpu_threads {
            let _ = handle.join();
        }

        // Flush any remaining COM1 bytes.
        drain_uart(&com1, &serial_sink);

        // Cleanly pause, halt, and detach all devices.
        if let Some(ref tap) = tap_dev {
            tap.pause();
        }
        if let Some((ref vioblk, _)) = disk_dev {
            vioblk.pause();
        }
        ps2.pause();
        hpet.pause();
        pm.pause();
        lpc.pause();
        hb.pause();

        if let Some(ref tap) = tap_dev {
            tap.halt();
        }
        if let Some((ref vioblk, ref backend)) = disk_dev {
            vioblk.halt();
            rt.block_on(backend.stop());
            backend.attachment().detach();
        }
        ps2.halt();
        hpet.halt();
        pm.halt();
        lpc.halt();
        hb.halt();

        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(err) = linux::run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("kvm_bench is only supported on Linux");
    std::process::exit(1);
}
