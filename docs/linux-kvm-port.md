# Propolis Linux/KVM Port: Architecture & Design Decisions

This is a living document tracking the architectural design, tradeoffs, and implementation decisions made while porting Oxide's Propolis VMM from illumos/bhyve to Linux/KVM (`x86_64`).

---

## Goals & Guiding Principles

1. **Preserve illumos/bhyve compatibility**: All Linux/KVM support is introduced behind clean `#[cfg(target_os = "linux")]` / `#[cfg(target_os = "illumos")]` boundaries (or platform-specific submodules) so upstream illumos/bhyve support remains intact.
2. **Preserve Propolis public APIs & device emulation**: Keep Propolis's existing `Machine`, `VmmHdl`, `PhysMap`/`Mapping`/`SubMapping`, `Vcpu`, `VmExit`/`VmEntry`, `PioBus`, `MmioBus`, `IntrPin`, `Lifecycle`, and `Migrate*` traits intact so `propolis-standalone`, `propolis-server`, `propolis-cli`, and all emulated devices (i440fx, PIIX3, UART 16550, PS/2, NVMe, VirtIO-block, VirtIO-vsock, VirtIO-net, fw_cfg, ramfb, pvpanic, Hyper-V enlightenments) work seamlessly.
3. **Zero unnecessary external dependencies**: Implement `crates/kvm-api` directly against the Linux x86_64 KVM ioctl ABI using only `libc`, keeping offline builds fast and dependency graphs minimal, while validating all struct sizes/offsets against `/usr/include/linux/kvm.h` and `/usr/include/asm/kvm.h`.
4. **Real end-to-end verification on `/dev/kvm`**: Beyond unit tests, validate by booting real x86_64 guest payloads (real mode, protected mode, long mode, SMP, interrupts, devices, snapshot/restore, and Linux kernel / firmware boot) directly on `/dev/kvm`.

---

## Decision Log

### D1: Dedicated `crates/kvm-api` Crate
- **Context**: Propolis isolates illumos bhyve ioctls in `crates/bhyve-api` (+ `crates/bhyve-api/sys`). We need Linux x86_64 KVM ioctls and structs.
- **Options considered**:
  1. Depend on `rust-vmm`'s `kvm-ioctls` + `kvm-bindings` from crates.io.
  2. Write a clean internal `crates/kvm-api` crate mirroring `crates/bhyve-api`.
- **Decision**: Option 2 (`crates/kvm-api`).
- **Tradeoffs**:
  - *Pros*: Zero new external crate dependencies; exact control over ioctls we need (including `KVM_CAP_X86_USER_SPACE_MSR`, `KVM_X86_SET_MSR_FILTER`, `KVM_CLEAR_DIRTY_LOG`, `KVM_GET_SREGS2`, `KVM_SIGNAL_MSI`, `KVM_CAP_X2APIC_API`); clean MPL-2.0 ownership; mirrors `crates/bhyve-api` layout.
  - *Cons*: We maintain the x86_64 ABI struct definitions ourselves. Mitigated by unit tests verifying struct sizes/layouts and live `/dev/kvm` tests.

### D2: Guest Physical Memory (2 MiB THP Anonymous DRAM + `memfd` Dual-`mmap` ROM)
- **Context**: In bhyve, the kernel allocates memsegs (`VM_ALLOC_MEMSEG`) and maps them into the VM; userspace calls `mmap()` on `/dev/vmm/<name>` twice: once at GPA with guest protections (`map_guest`, e.g., `PROT_READ` for ROM) and once at `devmem_offset` with `PROT_READ | PROT_WRITE` (`map_seg`, used by `populate_rom` and `direct_writable_region_by_name`).
- **Decision**:
  - **DRAM regions**: Backed by a single 2 MiB-aligned `MAP_PRIVATE | MAP_ANONYMOUS` mapping with `madvise(MADV_HUGEPAGE)` shared between `map_guest` and `map_seg`. This lets KVM back guest RAM with 2 MiB NPT/EPT Transparent Huge Pages (`AnonHugePages`), cutting cold Linux boot time in half (`491 ms -> 259 ms`), lowering `VmRSS`, and boosting guest memory/network throughput across the board.
  - **ROM regions**: Backed by an anonymous `memfd_create(MFD_CLOEXEC)` fd mapped twice (`map_seg` RW for `populate_rom` + `KVM_MEM_READONLY` memslot, and `map_guest` RO for guest-protection invariants).
- **Tradeoffs**:
  - *Pros*: Preserves Propolis's exact `Mapping`/`SubMapping` protection invariants for ROM while giving DRAM native 2 MiB THP performance without requiring `/sys/kernel/mm/transparent_hugepage/shmem_enabled` or double-counting VMA RSS; zero temp files on disk.
  - *Cons*: Slightly more virtual address reservation during 2 MiB alignment (`size + 2 MiB`, with prefix/suffix immediately `munmap`ped). Negligible on 64-bit hosts.

### D3: KVM TSS & Identity Map Address Placement
- **Context**: Intel VT-x requires `KVM_SET_TSS_ADDR` (3 pages) and `KVM_SET_IDENTITY_MAP_ADDR` (1 page) in a GPA range not occupied by RAM, ROM, or active MMIO.
- **Decision**: Place TSS at `0xfeff_b000` (3 pages: `0xfeff_b000..0xfeff_e000`) and Identity Map at `0xfeff_e000` (1 page: `0xfeff_e000..0xfeff_f000`).
- **Rationale**: Propolis's memory map uses `0x0..0xc000_0000` (lowmem), `0xc000_0000..0xe000_0000` (dev32), `0xe000_0000..0xf000_0000` (pcicfg), `0xf000_0000..0xfeef_ffff` (PCI MMIO32 window), `0xfec0_0000` (IOAPIC), `0xfed0_0000` (HPET), `0xfee0_0000` (LAPIC), and `0xff00_0000..0x1_0000_0000` (up to 16 MiB bootrom). `0xfeff_b000..0xfeff_f000` sits cleanly in the gap between LAPIC (`0xfee0_0000`) and `0xff00_0000`, avoiding conflicts even with 4 MiB or 16 MiB OVMF images.

### D4: In-Kernel vs Userspace Legacy Chipset Devices
- **Context**: bhyve emulates PIC, IOAPIC, LAPIC, PIT, RTC, ACPI PM Timer, and HPET in-kernel. KVM's `KVM_CREATE_IRQCHIP` + `KVM_CREATE_PIT2` only provides PIC, IOAPIC, LAPIC, and PIT (+ port `0x61` speaker dummy).
- **Decision**:
  - **In-kernel (KVM)**: 8259A PIC (`BhyveAtPic`), IOAPIC (`BhyveIoApic`), LAPIC (`Vcpu` LAPIC), 8254 PIT (`BhyveAtPit`). State export/import translates between KVM structs (`kvm_irqchip`, `kvm_lapic_state`, `kvm_pit_state2`) and Propolis migration schemas (`AtPicV1`, `IoApicV1`, `LapicV1`, `AtPitV1`).
  - **Userspace (Linux/KVM)**:
    - **MC146818 CMOS/RTC** (ports `0x70`/`0x71`): Hosted in `VmmHdl` so `hdl.rtc_write`/`rtc_read`/`rtc_settime` work transparently, and registered on `bus_pio` by `Piix3Lpc::attach()`. Full BCD/binary time registers, status regs A-D, CMOS NVRAM (required by OVMF for memory sizing), and `BhyveRtcV2` migration.
    - **ACPI PM Timer** (3.579545 MHz, port `0xb008`): Hosted in `VmmHdl` / served directly by `Piix3PM::pmreg_read(PmReg::PmTmr)` on Linux, honoring `pause()`/`resume()` and `PmTimerV1` migration.
    - **HPET** (MMIO `0xfed0_0000`, 10 MHz, 8 timers): Hosted in `VmmHdl` and registered on `bus_mmio` during `Machine` finalization on Linux, supporting counter/comparator registers and `HpetV1` migration.

### D5: Dirty Page Tracking & Re-Dirtying Support on KVM
- **Context**: `propolis-server` live migration uses `VmmHdl::track_dirty_pages(start_gpa, bitmap)` (fetch-and-clear arbitrary GPA range) and optionally `VmmHdl::set_dirty_pages(start_gpa, bitmap)` (re-dirty pages after a failed migration).
- **Decision**: Enable `KVM_MEM_LOG_DIRTY_PAGES` on DRAM slots when `CreateOpts.track_dirty` is set. Maintain a per-slot cached dirty bitmap in `VmmHdl`.
  - `track_dirty_pages()` fetches `KVM_GET_DIRTY_LOG` for overlapping slots, ORs into the cache, then extracts and clears the requested `[start_gpa, end_gpa)` bits.
  - `set_dirty_pages()` ORs the provided bits back into the per-slot cache, enabling `can_npt_operate() == true` and preserving full failed-migration correctness.

### D6: vCPU Barrier / Kick Mechanism (`Vcpu::barrier`)
- **Context**: Propolis calls `vcpu.barrier()` from another thread to force a vCPU blocked in `VM_RUN` (including in `HLT`) to exit immediately with `VmExitKind::Bogus`.
- **Decision**: Use a dedicated real-time signal (`SIGRTMIN + 0`) installed without `SA_RESTART`, combined with `kvm_run.immediate_exit` and an atomic `kick_pending` flag + `running_tid` (`pthread_t`).
  - `barrier()` sets `kick_pending = true`, sets `kvm_run.immediate_exit = 1`, and sends `pthread_kill(tid, sig)` if a thread is in `run()`.
  - `run()` records `pthread_self()`, checks `kick_pending || exit_when_consistent` to set `immediate_exit`, runs `KVM_RUN`, and maps `EINTR` to `VmExitKind::Bogus`.
  - Avoids lost-wakeup races between `barrier()` and `KVM_RUN` entry.

### D7: Multi-Count PIO (`REP INS` / `REP OUTS`) & MSR Exit Protocol
- **Context**: KVM delivers `REP INS`/`REP OUTS` as a single `KVM_EXIT_IO` with `count > 1` (e.g., OVMF fw_cfg transfers), whereas Propolis's `VmExitKind::Inout` represents a single transfer. KVM's `KVM_EXIT_X86_RDMSR`/`WRMSR` expects results in `kvm_run.msr.data` and `#GP` via `kvm_run.msr.error = 1`.
- **Decision**:
  - Track `PendingIo` in `KvmVcpu` to step through `0..count` elements across successive `VmEntry::InoutFulfill` calls before re-entering `KVM_RUN`.
  - Track `PendingMsr` in `KvmVcpu`: intercept `set_reg(RAX/RDX)` and `inject_gp()` during MSR exit handling to populate `kvm_run.msr.data` and `kvm_run.msr.error` before re-entering `KVM_RUN`.

### D8: Linux Supporting Subsystems
- **`crates/pbind`**: Implement `bind_lwp()` using `sched_setaffinity` / `sched_getaffinity` on Linux.
- **`crates/cpuid-utils`**: Implement `query_complete()` on Linux using `/dev/kvm` (`KVM_GET_SUPPORTED_CPUID`), falling back to host `cpuid` if requested.
- **`lib/propolis/src/vsock/poller_linux.rs`**: Implement a real Linux `epoll` + `eventfd` vsock poller replacing `poller_stub.rs` on Linux so VirtIO-vsock works natively.
- **`lib/propolis/src/hw/virtio/tap.rs`**: Add `PciVirtioTap` VirtIO-net device backed by Linux `/dev/net/tun` (`IFF_TAP | IFF_NO_PI`), wired into `propolis-standalone` as `"pci-virtio-tap"`.

---

### D9: Selective Userspace MSR Filtering for Hyper-V Enlightenments
- **Context**: KVM handles architectural x86 MSRs in-kernel (injecting `#GP` for unimplemented MSRs as real CPUs do). Propolis's `HyperV` enlightenment emulates Hyper-V MSRs (`0x4000_0000..=0x4000_0021`) in userspace via `Enlightenment::rdmsr`/`wrmsr`.
- **Decision**: Enable `KVM_CAP_X86_USER_SPACE_MSR` with `KVM_MSR_EXIT_REASON_FILTER` on VM creation, and when `HyperV::attach()` runs, install a `KVM_X86_SET_MSR_FILTER` (`KVM_MSR_FILTER_DEFAULT_ALLOW`) denying only `0x4000_0000..=0x4000_00ff` (256 MSRs) so only Hyper-V MSRs trap to userspace while standard MSRs remain fast and architecturally accurate in-kernel.

### D10: PIIX3/ACPI Reset Port `0xcf9` & Reset State Capture
- **Context**: Propolis's FADT advertises `reset_reg = 0xcf9` (`PORT_ACPI_RESET_ADDR`), which falls inside `0xcf8..=0xcfb` (`PORT_PCI_CONFIG_ADDR`). On reboot (`Machine::reinitialize()`), KVM's in-kernel PIC, IOAPIC, PIT2, and per-vCPU `sregs`/`lapic` must be returned to architectural reset state without wiping RTC CMOS NVRAM (which stores guest RAM sizing).
- **Decision**:
  - Intercept 1-byte writes at offset 1 (`0xcf9`) in `I440FxHostBridge::pio_rw()` and pulse `self.pin_reset` when bit 2 (`RCPU`) is set.
  - Capture fresh KVM PIC/IOAPIC/PIT2 state right after VM creation and fresh `sregs`/`lapic` right after vCPU creation; restore them in `reinit()` and `reboot_state()` while preserving RTC CMOS NVRAM.

### D11: Linux Build Note (OpenSSL 3 on Hosts with OpenSSL 4)
- On newer Linux distributions shipping OpenSSL 4 as default `/usr/include/openssl`, `openssl-sys 0.9.107` (pulled in by `omicron`/`crucible` for `propolis-server`) requires pointing at OpenSSL 3 headers/libs (e.g., `PKG_CONFIG_PATH=/usr/lib/openssl-3/pkgconfig` or `OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3`).

### D12: `EAGAIN` from `KVM_RUN` During SMP AP Startup
- **Context**: When an AP receives an INIT-SIPI sequence via the in-kernel LAPIC, KVM transitions the AP out of `MP_STATE_UNINITIALIZED` / `WAIT_FOR_SIPI` and may return `-EAGAIN` from `KVM_RUN` before entering guest mode.
- **Decision**: Treat both `EINTR` and `EAGAIN` from `KVM_RUN` as `VmExitKind::Bogus` in `KvmVcpu::run()`, letting the Propolis vCPU loop immediately re-enter `KVM_RUN`.

### D13: Atomic `KVM_SET_SREGS` & `EFER.LMA` Sync for 64-Bit Long Mode & Migration
- **Context**: Propolis's bhyve-oriented vCPU import restores control registers (`cr0`, `cr3`, `cr4`, `efer`, `apic_base`) and segment descriptors individually via `set_reg` / `set_segreg`. On Linux KVM, setting `CR0.PG` while `EFER.LME` is set without updating `EFER.LMA`, or writing long-mode `CR0`/`CR4`/`EFER` one register at a time via separate `KVM_SET_SREGS` calls, causes KVM to reject intermediate states with `EINVAL`.
- **Decision**:
  - Automatically synchronize `sregs.efer` `LMA` bit whenever `set_reg(VM_REG_GUEST_CR0)` enables/disables `CR0.PG` with `EFER.LME` set.
  - Add atomic `KvmVcpu::write_ctrl_regs_v1()` and `KvmVcpu::write_seg_regs_v1()` helpers used by `Vcpu::import()` on Linux so all control/segment registers and descriptor tables are committed in single `KVM_SET_SREGS` ioctls.

### D14: `PioBus` Base-Port + Offset Convention for Userspace RTC
- **Context**: Propolis's `PioBus` passes `(base_port, rwo)` to handlers where `rwo.offset()` distinguishes ports within the registered range (`0` = `0x70` index register, `1` = `0x71` data register), rather than passing the exact I/O port number.
- **Decision**: Dispatch `KvmRtc::pio_rw()` on `rwo.offset()` (`0` vs `1`) rather than `port`. Verified both by direct unit/integration tests and by booting a real Linux kernel (`rtc_cmos` driver reading our emulated CMOS clock).

### D15: Dynamic Bootrom Sizing (2 MiB to 16 MiB) in `propolis-standalone` & `propolis-server`
- **Context**: Oxide's illumos OVMF build is 2 MiB (`MAX_ROM_SIZE = 0x20_0000`), whereas standard Linux distro OVMF builds are commonly 4 MiB (or larger). Both `propolis-standalone` and `propolis-server` previously fixed the bootrom region to 2 MiB.
- **Decision**: Preserve `MAX_ROM_SIZE = 2 MiB` as the minimum bootrom region size (keeping 2 MiB Oxide OVMF memory layout unchanged) and dynamically expand up to `MAX_BOOTROM_SIZE = 16 MiB` (`0xff00_0000..0x1_0000_0000`, safely above KVM TSS at `0xfeff_b000..0xfeff_f000` and matching SMBIOS Type 0 limits).

### D16: Linux Networking & Reservoir Handling in `propolis-standalone` and `propolis-server`
- **Reservoir**: Linux KVM does not use illumos's VMM memory reservoir. `propolis-server`'s `reservoir_decide()` returns `false` cleanly on Linux (including under `--features omicron-build`), and `propolis-standalone` skips reservoir allocation on Linux.
- **Networking**:
  - `propolis-standalone` supports `"pci-virtio-tap"` backed by `PciVirtioTap` (`/dev/net/tun` with `IFF_TAP | IFF_NO_PI`), plus `--start-immediately` / `--no-wait-console` for non-interactive/automated runs.
  - `propolis-server`'s `initialize_network_devices()` uses `PciVirtioTap` under `#[cfg(target_os = "linux")]` (deriving a deterministic locally-administered unicast MAC from `interface_id`) while preserving `PciVirtioViona` on illumos.

### D17: Deferred `KVM_NMI` Delivery on the vCPU Thread
- **Context**: Calling `ioctl(vcpu_fd, KVM_NMI)` directly from a non-vCPU thread (such as `propolis-server`'s `POST /instance/nmi` handler) deadlocks in the Linux kernel: `KVM_NMI` acquires `vcpu->mutex`, which the vCPU thread holds continuously while parked inside `KVM_RUN` (e.g., `HLT`).
- **Decision**: `KvmVcpu::inject_nmi()` sets `nmi_pending: AtomicBool` and wakes a running vCPU via `immediate_exit = 1` + `pthread_kill(tid, kick_signal())`. `KvmVcpu::run()` checks and clears `nmi_pending` right after publishing `running_tid` and before entering `KVM_RUN`, invoking `self.fd.nmi()` safely on the vCPU's own thread with zero lock contention.

### D18: 15-Bit Extended Destination ID Encoding in `KvmVm::lapic_msi()`
- **Context**: With `KVM_CAP_X2APIC_API` (`KVM_X2APIC_API_USE_32BIT_IDS`) active, Linux KVM decodes the 32-bit MSI destination ID as `((address_lo >> 12) & 0xff) | (address_hi & 0xffff_ff00)` and rejects any non-zero bits in `address_hi[7:0]` with `-EINVAL`.
- **Decision**: When translating legacy 15-bit extended destination IDs (`address_lo[11:5]` with `address_hi == 0`), shift `ext_dest` into `address_hi = ext_dest << 8` and clear bits `[11:5]` from `address_lo`, preserving both standard 8-bit xAPIC MSIs and full 64-bit x2APIC MSIs.

### D19: HPET Migration Snapshot Time-Base Consistency
- **Context**: `KvmHpet::export()` originally snapshotted `current_counter()` into `HpetV1.count_base` while still exporting the original `self.time_base_ns` from when HPET was enabled. Upon `import()`, `current_counter()` added `(now - time_base_ns)` a second time, doubling accumulated HPET uptime on every migration.
- **Decision**: When HPET is enabled, `KvmHpet::export()` snapshots both `count_base` and `time_base = now - boot_hrtime` at the same timestamp `now` (`paused_at_ns.unwrap_or_else(host_monotonic_ns)`), keeping HPET continuous and monotonic across migrations.

### D20: PHD Conformance Framework (`phd-tests`) on Linux KVM
- **Context**: Oxide's PHD conformance framework assumed illumos `libkvm` (`set_vmm_globals`), `pfexec` for spawning/killing `propolis-server` and `gcore`, and `pfexec zfs` for cloning disk images.
- **Decision**: Keep all illumos behavior under `#[cfg(target_os = "illumos")]`. On Linux (`phd-tests/framework/src/host_api/linux.rs`, `test_vm/server.rs`, `disk/file.rs`), verify `/dev/kvm` accessibility directly, invoke `propolis-server` and `SIGTERM` without `pfexec`, and use direct `std::fs::copy` file-backed disks. All 68 PHD tests compile and register cleanly on Linux.

### D21: High-Performance `PciVirtioTap` (`IFF_VNET_HDR`, Offloads, `MRG_RXBUF`, `EVENT_IDX`, Async TX/RX)
- **Context**: Initial `PciVirtioTap` used plain `IFF_TAP | IFF_NO_PI` without offloads, fired an MSI-X ioctl per packet, and processed TX synchronously on the vCPU thread (limiting 64B UDP TX bursts to ~67 Kpps).
- **Decision**:
  - Open TAP with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR` (falling back to `IFF_TAP | IFF_NO_PI` if attaching to a non-`VNET_HDR` persistent TAP; auto-detecting `IFF_VNET_HDR` via `TUNGETIFF` in `from_fd()`).
  - Advertise `VIRTIO_NET_F_CSUM`, `GUEST_CSUM`, `HOST/GUEST_TSO4/TSO6/ECN`, `VIRTIO_NET_F_MGR_RXBUF`, and `VIRTIO_F_EVENT_IDX`, configuring `TUNSETVNETHDRSZ` and `TUNSETOFFLOAD` on feature negotiation.
  - Add `VirtQueue::push_used_no_notify()` + `notify_used()` to coalesce MSI-X interrupts across 64-frame RX/TX bursts.
  - Implement mergeable RX buffer splitting (`num_buffers` at offset 10..12 of `virtio_net_hdr_v1`) for 64 KiB GSO/TSO RX segments, and arm `enable_intr()` + `SeqCst` fence before sleeping on `NoRxBuffers` to avoid `VIRTIO_F_EVENT_IDX` wakeup stalls.
  - Offload TX to a dedicated async `virtio-tap-tx` worker thread (with inline fallback when `start()` has not been called), lifting 64B UDP TX rate 3.36x (67.0 -> 225.3 Kpps) and TCP TX/RX to 15.1 / 42.0 Gbps.

---

## Comparative Benchmark: Propolis (Linux KVM) vs Cloud Hypervisor v55.0

Measured on Linux `7.3.6-17-omarchy` (`x86_64`, AMD Zen 5) with identical guest kernel (`vmlinuz`), custom static C initramfs (`tools/bench_vs_cloud_hypervisor.py`), 2 vCPUs, 512 MiB RAM, 128 MiB tmpfs `virtio-blk` (`queue_size=256`), and real kernel TAP `tap0` (`IFF_VNET_HDR`, `queue_size=256`, `10.77.0.1/24 <-> 10.77.0.2/24` inside `unshare -U -r -n`), using `propolis` release example `kvm_bench` (`--release`) vs `/usr/bin/cloud-hypervisor-static` (5 boot trials, 3 full workload trials, medians reported):

| Metric | Propolis KVM | Cloud-HV v55 | Ratio (Prop/CH) | Notes |
|---|---:|---:|---:|---|
| Cold boot to `/init` | **259.6 ms** | 238.8 ms | 1.09x | Cut from 491 ms via 2 MiB THP DRAM; remaining ~20 ms is `Bhyve` PIT TSC cal vs CH `kvm-clock` |
| Host `VmRSS` | 196.9 MiB | 180.1 MiB | 1.09x | Down from 213.5 MiB by eliminating DRAM double-mapping |
| Guest CPU compute | 59.44 ms | 60.08 ms | 0.99x | Native KVM parity |
| `CPUID` VM-exit | 1,290 ns | 1,311 ns | 0.98x | Parity |
| Userspace PIO (`0x3fd` UART LSR) | **4,361 ns** | 5,703 ns | **0.76x** | **Propolis 24% faster** |
| `virtio-blk` Seq Write (1 MiB) | **5,826 MiB/s** | 4,372 MiB/s | **1.33x** | **Propolis 33% faster** |
| `virtio-blk` Seq Read (1 MiB) | **8,041 MiB/s** | 5,554 MiB/s | **1.45x** | **Propolis 45% faster** |
| `virtio-blk` 4K Rand Read QD=1 | 38.7k IOPS (25.8 µs) | 39.8k IOPS (25.1 µs) | 0.97x | Parity |
| `virtio-blk` 4K Rand Write QD=1 | 38.9k IOPS (25.7 µs) | 38.9k IOPS (25.7 µs) | 1.00x | Parity |
| `virtio-blk` 4K Rand Read 4T | 76.0k IOPS | 122.0k IOPS | 0.62x | Propolis `FileBackend` threadpool vs CH `io_uring` |
| `virtio-blk` 4K Rand Write 4T | 75.3k IOPS | 97.4k IOPS | 0.77x | Same |
| `virtio-net` TCP RTT p50 / p99 | 28.3 / 42.8 µs | 24.2 / 35.2 µs | 1.17x | CH uses in-kernel `KVM_IOEVENTFD`; Propolis wakes TX via userspace kick + `eventfd` |
| `virtio-net` TCP Bulk TX (256 MiB) | **17.72 Gbps** | 7.43 Gbps | **2.38x** | **Propolis 2.38x faster** |
| `virtio-net` TCP Bulk RX (256 MiB) | **44.98 Gbps** | 14.38 Gbps | **3.13x** | **Propolis 3.13x faster** |
| `virtio-net` UDP 64B TX rate | **263.8 Kpps** | 251.1 Kpps | **1.05x** | **Propolis 5% faster** (up 3.94x from 67.0 Kpps) |

---

## Conformance Verification Summary

- **Low-level KVM / bhyve-parity conformance** (`lib/propolis/tests/kvm_conformance.rs`, 12/12): triple fault + reinit, NMI vector 2 in 64-bit long mode, unmapped PIO/MMIO all-1s semantics, ROM write protection, full XSAVE/SSE/GPR/MSR preservation across migration, x2APIC self-IPI + xAPIC/15-bit/x2APIC MSI delivery, all-width `rep ins*/outs*` (DF=0 & DF=1), dirty-page + `set_dirty_pages` re-dirty roundtrip, TSC/PMTimer/HPET/RTC monotonicity + pause freeze + time migration, NVMe PCI Identify/Write/Flush/Read DMA, 4-vCPU SMT CPUID + Hyper-V leaves, and 10x pause/resume/reset stress.
- **Real Linux guest driver conformance** (`lib/propolis/tests/kvm_linux_guest.rs`, 1/1): boots the real host Linux kernel with Propolis's generated ACPI tables (`RSDP`/`XSDT`/`FADT`/`MADT`/`DSDT`) into a static C `/init` inside an in-memory initramfs, verifying 2-vCPU SMP scheduling, `CLOCK_MONOTONIC`/`acpi_pm`/`rtc_cmos`, real Linux `virtio_blk` (`/dev/vda`), real Linux `nvme` (`/dev/nvme0n1` with MSI-X queues), real Linux `AF_VSOCK` (64 KiB round-trip through `poller_linux`), and real ACPI S5 poweroff.
- **`propolis-server` & live-migration conformance** (`bin/propolis-server/tests/kvm_server_conformance.rs`, 5/5): 4 MiB ROM + state machine + reboot CMOS persistence, HTTP `POST /instance/nmi`, ACPI graceful shutdown (`PWRBTN_STS`), 64-page heavy dirty-RAM live migration across two `propolis-server` instances, and multi-path migration failure/abort recovery + retry.
- **PHD framework (`phd-runner`)**: 4/4 `phd-framework` unit tests + 7/7 non-OS-image PHD tests (`server_state_machine::*`, `smoke::instance_spec_get_test`, `cpuid::cpuid_instance_spec_round_trip_test`) live on Linux KVM.

---

## Implementation Progress

- [x] Step 1: `crates/kvm-api` crate with full x86_64 bindings & ABI tests
- [x] Step 2: KVM backend in `lib/propolis/src/vmm/` (hdl, mem, machine, time)
- [x] Step 3: KVM backend in `lib/propolis/src/vcpu.rs` & `exits.rs` (execution, regs, CPUID, migration)
- [x] Step 4: Userspace RTC, PM timer, HPET & KVM in-kernel PIC/IOAPIC/PIT state migration
- [x] Step 5: Linux `pbind`, `cpuid-utils`, `vsock` epoll poller, and `virtio-tap`
- [x] Step 6: `propolis-standalone` and `propolis-server` Linux KVM integration
- [x] Step 7: End-to-end & exhaustive conformance verification (KVM parity, real Linux guest drivers, live migration, PHD framework, CI checks)
