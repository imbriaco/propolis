// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Real Linux guest kernel + userspace conformance test suite for Propolis's
//! Linux KVM port.
//!
//! Boots a real host Linux x86_64 `bzImage` kernel with an in-memory `newc`
//! initramfs containing a statically-linked `/init` binary and any required
//! loadable kernel modules (`.ko` decompressed from `/usr/lib/modules`), using
//! Propolis's real ACPI tables (RSDP/XSDT/FADT/MADT/DSDT/SSDT), 2-vCPU SMP,
//! I440FX/PIIX3 chipset, HPET, COM1 UART, PS/2 controller, fw_cfg, VirtIO-Block,
//! NVMe, VirtIO-Vsock, and VirtIO-Net (`PciVirtioTap`).

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::num::NonZeroUsize;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use propolis::block::{self, Backend};
use propolis::chardev::Source;
use propolis::common::{
    DeviceMetadataMap, GuestAddr, GuestRegion, Lifecycle, MB,
};
use propolis::exits::{self, VmEntry, VmExitKind};
use propolis::firmware::{acpi, smbios};
use propolis::hw::bhyve::BhyveHpet;
use propolis::hw::chipset::{i440fx, Chipset};
use propolis::hw::ibmpc;
use propolis::hw::nvme::PciNvme;
use propolis::hw::pci;
use propolis::hw::ps2::ctrl::PS2Ctrl;
use propolis::hw::qemu::fwcfg::{self, Entry};
use propolis::hw::uart::{LpcUart, LpcUartMetadata};
use propolis::hw::virtio::{PciVirtioBlock, PciVirtioSock, PciVirtioTap};
use propolis::intr_pins::FuncPin;
use propolis::vcpu::Vcpu;
use propolis::vmm::{self, Builder, CreateOpts, Machine};
use propolis::vsock::proxy::VsockPortMapping;
use propolis::vsock::GuestCid;
use slog::{Discard, Logger};

const ROM_SIZE: usize = 64 * 1024;
const ROM_BASE: usize = 0x1_0000_0000 - ROM_SIZE;
const GUEST_MEM_SIZE: usize = 256 * MB;

const RSDP_GPA: u64 = 0x000e_0000;
const ACPI_TABLES_GPA: u64 = 0x0ff0_0000;
const ACPI_TABLES_SIZE: u64 = 0x0010_0000;

const EXPECTED_RTC_EPOCH: u64 = 1_700_000_000;
const VSOCK_TEST_PORT: u32 = 5000;
const VSOCK_BANNER: &[u8] = b"HELLO-FROM-REAL-LINUX-GUEST\n";
const VSOCK_PAYLOAD_LEN: usize = 64 * 1024;
const VSOCK_TOTAL_LEN: usize = VSOCK_BANNER.len() + VSOCK_PAYLOAD_LEN;

const VIRTIO_NET_MAC: [u8; 6] = [0x02, 0x50, 0x52, 0x4f, 0x50, 0x01];
const VIRTIO_NET_ETHERTYPE: u16 = 0x88b5;
const VIRTIO_NET_MAGIC_XOR: u8 = 0x5a;
const VIRTIO_NET_FRAME_COUNT: usize = 32;

fn have_kvm() -> bool {
    std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

fn discard_log() -> Logger {
    Logger::root(Discard, slog::o!())
}

fn write_ram(machine: &Machine, gpa: u64, data: &[u8]) {
    let mem = machine.acc_mem.access().unwrap();
    let sub =
        mem.writable_region(&GuestRegion(GuestAddr(gpa), data.len())).unwrap();
    assert_eq!(sub.write_bytes(data).unwrap(), data.len());
}

/// Deterministic 4 KiB block test pattern matching the C `/init` guest code.
fn block_pattern(seed_mul: u32, seed_xor: u32, shift: u32) -> [u8; 4096] {
    let mut buf = [0u8; 4096];
    for (i, byte) in buf.iter_mut().enumerate() {
        let i = i as u32;
        *byte = (((i.wrapping_mul(seed_mul).wrapping_add(seed_xor))
            ^ (i >> shift))
            & 0xff) as u8;
    }
    buf
}

/// Find the newest installed Linux kernel directory under `/usr/lib/modules`
/// containing `vmlinuz`, `modules.builtin`, and `modules.dep`.
fn find_host_kernel_dir() -> Option<PathBuf> {
    let mut candidates: Vec<(Vec<u32>, String, PathBuf)> =
        std::fs::read_dir("/usr/lib/modules")
            .ok()?
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                if !path.is_dir() {
                    return None;
                }
                if !path.join("vmlinuz").exists()
                    || !path.join("modules.builtin").exists()
                    || !path.join("modules.dep").exists()
                {
                    return None;
                }
                let name = path.file_name()?.to_string_lossy().into_owned();
                let ver_nums: Vec<u32> = name
                    .split(|c: char| !c.is_ascii_digit())
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse::<u32>().ok())
                    .collect();
                Some((ver_nums, name, path))
            })
            .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.pop().map(|(_, _, path)| path)
}

fn normalize_mod_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| raw.to_string());
    let base = base
        .strip_suffix(".ko.zst")
        .or_else(|| base.strip_suffix(".ko.gz"))
        .or_else(|| base.strip_suffix(".ko.xz"))
        .or_else(|| base.strip_suffix(".ko"))
        .unwrap_or(&base);
    base.replace('-', "_")
}

fn decompress_module(path: &Path) -> Vec<u8> {
    let name = path.file_name().unwrap().to_string_lossy();
    if name.ends_with(".zst") {
        let out = Command::new("zstd")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .expect("run zstd -d -c");
        assert!(
            out.status.success(),
            "zstd failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    } else if name.ends_with(".gz") {
        let out = Command::new("gzip")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .expect("run gzip -d -c");
        assert!(
            out.status.success(),
            "gzip failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    } else if name.ends_with(".xz") {
        let out = Command::new("xz")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .expect("run xz -d -c");
        assert!(
            out.status.success(),
            "xz failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    } else {
        std::fs::read(path).expect("read raw .ko module")
    }
}

/// Resolve and decompress required kernel modules (with transitive dependencies
/// in topological load order), skipping any module already built into the
/// kernel according to `modules.builtin`.
fn collect_kernel_modules(
    kernel_dir: &Path,
    wanted: &[&str],
) -> Vec<(String, Vec<u8>)> {
    let builtin_text =
        std::fs::read_to_string(kernel_dir.join("modules.builtin"))
            .expect("read modules.builtin");
    let builtin: HashSet<String> = builtin_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(normalize_mod_name)
        .collect();

    let dep_text = std::fs::read_to_string(kernel_dir.join("modules.dep"))
        .expect("read modules.dep");
    let mut dep_map: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for line in dep_text.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let lhs = lhs.trim();
        let name = normalize_mod_name(lhs);
        let deps: Vec<String> =
            rhs.split_whitespace().map(|d| d.trim().to_string()).collect();
        dep_map.insert(name, (lhs.to_string(), deps));
    }

    let mut visited: HashSet<String> = HashSet::new();
    let mut order: Vec<(String, String)> = Vec::new();

    fn visit(
        mod_name: &str,
        builtin: &HashSet<String>,
        dep_map: &BTreeMap<String, (String, Vec<String>)>,
        visited: &mut HashSet<String>,
        order: &mut Vec<(String, String)>,
    ) {
        let norm = normalize_mod_name(mod_name);
        if builtin.contains(&norm) || !visited.insert(norm.clone()) {
            return;
        }
        let Some((rel_path, deps)) = dep_map.get(&norm) else {
            panic!("kernel module `{norm}` not found in modules.builtin or modules.dep");
        };
        for dep in deps {
            visit(dep, builtin, dep_map, visited, order);
        }
        order.push((norm, rel_path.clone()));
    }

    for &m in wanted {
        visit(m, &builtin, &dep_map, &mut visited, &mut order);
    }

    order
        .into_iter()
        .map(|(name, rel_path)| {
            let data = decompress_module(&kernel_dir.join(&rel_path));
            (format!("{name}.ko"), data)
        })
        .collect()
}

/// Minimal in-memory SVR4 `newc` (`070701`) CPIO archive writer for Linux
/// initramfs.
struct NewcCpio {
    buf: Vec<u8>,
    next_ino: u32,
}

impl NewcCpio {
    fn new() -> Self {
        Self { buf: Vec::new(), next_ino: 1 }
    }

    fn pad4(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    fn add_entry(&mut self, name: &str, mode: u32, nlink: u32, data: &[u8]) {
        let name_bytes = name.as_bytes();
        let namesize = name_bytes.len() + 1;
        let ino = self.next_ino;
        self.next_ino += 1;

        let header = format!(
            "070701{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}\
             {mtime:08x}{filesize:08x}{devmaj:08x}{devmin:08x}\
             {rdevmaj:08x}{rdevmin:08x}{namesize:08x}{check:08x}",
            ino = ino,
            mode = mode,
            uid = 0u32,
            gid = 0u32,
            nlink = nlink,
            mtime = 0u32,
            filesize = data.len() as u32,
            devmaj = 0u32,
            devmin = 0u32,
            rdevmaj = 0u32,
            rdevmin = 0u32,
            namesize = namesize as u32,
            check = 0u32,
        );
        assert_eq!(header.len(), 110);
        self.buf.extend_from_slice(header.as_bytes());
        self.buf.extend_from_slice(name_bytes);
        self.buf.push(0);
        self.pad4();
        self.buf.extend_from_slice(data);
        self.pad4();
    }

    fn add_dir(&mut self, name: &str) {
        self.add_entry(name, 0o040755, 2, &[]);
    }

    fn add_file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.add_entry(name, 0o100000 | (mode & 0o7777), 1, data);
    }

    fn finish(mut self) -> Vec<u8> {
        self.add_entry("TRAILER!!!", 0, 1, &[]);
        while !self.buf.len().is_multiple_of(512) {
            self.buf.push(0);
        }
        self.buf
    }
}

/// Compile the statically-linked C `/init` conformance runner on the fly into
/// a temporary directory using `gcc -O2 -static`.
fn compile_guest_init(tmpdir: &Path) -> Vec<u8> {
    let c_src = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>

#define EXPECTED_RTC_EPOCH 1700000000LL
#define VSOCK_PORT 5000U
#define VSOCK_BANNER "HELLO-FROM-REAL-LINUX-GUEST\n"
#define VSOCK_PAYLOAD_LEN 65536
#define VIRTIO_NET_ETHERTYPE 0x88B5U
#define VIRTIO_NET_MAGIC_XOR 0x5AU
#define VIRTIO_NET_FRAME_COUNT 32
#define VIRTIO_NET_EXPECTED_MAC "02:50:52:4f:50:01"

static void emit_line(const char *msg) {
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "\n%s\n", msg);
    if (n > 0) {
        ssize_t ignored = write(STDOUT_FILENO, buf, (size_t)n);
        (void)ignored;
    }
}

static void quiet_console_printk(void) {
    int fd = open("/proc/sys/kernel/printk", O_WRONLY);
    if (fd >= 0) {
        ssize_t ignored = write(fd, "4 4 1 7\n", 8);
        (void)ignored;
        close(fd);
    }
}

static int read_text_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return 0;
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t mul, uint32_t add, uint32_t shift) {
    for (size_t i = 0; i < len; i++) {
        uint32_t idx = (uint32_t)i;
        buf[i] = (uint8_t)(((idx * mul + add) ^ (idx >> shift)) & 0xffU);
    }
}

static int load_modules(void) {
    FILE *fp = fopen("/modules/load.list", "r");
    if (!fp) {
        printf("INFO: no /modules/load.list\n");
        fflush(stdout);
        return 0;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;
        int fd = open(line, O_RDONLY);
        if (fd < 0) {
            printf("WARN: failed to open module %s: %s\n", line, strerror(errno));
            fflush(stdout);
            continue;
        }
        long rc = syscall(SYS_finit_module, fd, "", 0);
        int saved_errno = errno;
        close(fd);
        if (rc != 0 && saved_errno != EEXIST) {
            printf("WARN: finit_module(%s) failed: %s\n", line, strerror(saved_errno));
            fflush(stdout);
        } else {
            printf("INFO: loaded module %s\n", line);
            fflush(stdout);
        }
    }
    fclose(fp);
    return 0;
}

static int wait_for_path(const char *path, int timeout_ms) {
    struct stat st;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += 50) {
        if (stat(path, &st) == 0) return 0;
        usleep(50000);
    }
    return -1;
}

static void drop_page_caches(void) {
    sync();
    int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
    if (fd >= 0) {
        ssize_t ignored = write(fd, "3\n", 2);
        (void)ignored;
        close(fd);
    }
}

static int test_block_device(
    const char *tag,
    const char *dev_path,
    uint32_t mul0, uint32_t add0, uint32_t sh0,
    uint32_t mul1, uint32_t add1, uint32_t sh1
) {
    if (wait_for_path(dev_path, 5000) != 0) {
        printf("FAIL:%s:device %s did not appear\n", tag, dev_path);
        fflush(stdout);
        return -1;
    }

    int fd = open(dev_path, O_RDWR);
    if (fd < 0) {
        printf("FAIL:%s:open(%s) failed: %s\n", tag, dev_path, strerror(errno));
        fflush(stdout);
        return -1;
    }

    uint8_t pat0[4096], pat64k[4096], rd0[4096], rd64k[4096];
    fill_pattern(pat0, sizeof(pat0), mul0, add0, sh0);
    fill_pattern(pat64k, sizeof(pat64k), mul1, add1, sh1);

    if (pwrite(fd, pat0, sizeof(pat0), 0) != (ssize_t)sizeof(pat0)) {
        printf("FAIL:%s:pwrite(0) failed: %s\n", tag, strerror(errno));
        close(fd);
        return -1;
    }
    if (pwrite(fd, pat64k, sizeof(pat64k), 65536) != (ssize_t)sizeof(pat64k)) {
        printf("FAIL:%s:pwrite(65536) failed: %s\n", tag, strerror(errno));
        close(fd);
        return -1;
    }
    if (fsync(fd) != 0) {
        printf("FAIL:%s:fsync failed: %s\n", tag, strerror(errno));
        close(fd);
        return -1;
    }

    drop_page_caches();

    memset(rd0, 0, sizeof(rd0));
    memset(rd64k, 0, sizeof(rd64k));
    if (pread(fd, rd0, sizeof(rd0), 0) != (ssize_t)sizeof(rd0)) {
        printf("FAIL:%s:pread(0) failed: %s\n", tag, strerror(errno));
        close(fd);
        return -1;
    }
    if (pread(fd, rd64k, sizeof(rd64k), 65536) != (ssize_t)sizeof(rd64k)) {
        printf("FAIL:%s:pread(65536) failed: %s\n", tag, strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);

    if (memcmp(pat0, rd0, sizeof(pat0)) != 0) {
        printf("FAIL:%s:readback mismatch at offset 0\n", tag);
        fflush(stdout);
        return -1;
    }
    if (memcmp(pat64k, rd64k, sizeof(pat64k)) != 0) {
        printf("FAIL:%s:readback mismatch at offset 65536\n", tag);
        fflush(stdout);
        return -1;
    }

    char pass_msg[64];
    snprintf(pass_msg, sizeof(pass_msg), "PASS:%s", tag);
    emit_line(pass_msg);
    return 0;
}

static int test_smp(void) {
    char online[64] = {0};
    if (read_text_file("/sys/devices/system/cpu/online", online, sizeof(online)) != 0) {
        printf("FAIL:SMP:cannot read cpu/online: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    printf("INFO: SMP online=%s nproc=%ld\n", online, nproc);
    fflush(stdout);
    if (nproc != 2 || strcmp(online, "0-1") != 0) {
        printf("FAIL:SMP:expected nproc=2 online=0-1, got nproc=%ld online=%s\n", nproc, online);
        fflush(stdout);
        return -1;
    }

    for (int cpu = 0; cpu < 2; cpu++) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            printf("FAIL:SMP:sched_setaffinity(%d) failed: %s\n", cpu, strerror(errno));
            fflush(stdout);
            return -1;
        }
        int cur = sched_getcpu();
        if (cur != cpu) {
            printf("FAIL:SMP:pinned to cpu %d but running on cpu %d\n", cpu, cur);
            fflush(stdout);
            return -1;
        }
    }
    cpu_set_t all;
    CPU_ZERO(&all);
    CPU_SET(0, &all);
    CPU_SET(1, &all);
    (void)sched_setaffinity(0, sizeof(all), &all);

    emit_line("PASS:SMP");
    return 0;
}

static int test_clocks(void) {
    struct timespec prev, cur;
    if (clock_gettime(CLOCK_MONOTONIC, &prev) != 0) {
        printf("FAIL:CLOCKS:clock_gettime failed: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }
    int64_t prev_ns = (int64_t)prev.tv_sec * 1000000000LL + prev.tv_nsec;
    int64_t first_ns = prev_ns;
    for (int i = 0; i < 500; i++) {
        for (volatile int k = 0; k < 32; k++) {
            __asm__ volatile("pause" ::: "memory");
        }
        if (clock_gettime(CLOCK_MONOTONIC, &cur) != 0) {
            printf("FAIL:CLOCKS:clock_gettime iter %d failed: %s\n", i, strerror(errno));
            fflush(stdout);
            return -1;
        }
        int64_t cur_ns = (int64_t)cur.tv_sec * 1000000000LL + cur.tv_nsec;
        if (cur_ns <= prev_ns) {
            printf("FAIL:CLOCKS:CLOCK_MONOTONIC did not strictly advance at iter %d (prev=%lld cur=%lld)\n",
                   i, (long long)prev_ns, (long long)cur_ns);
            fflush(stdout);
            return -1;
        }
        prev_ns = cur_ns;
    }

    char avail[256] = {0};
    char current[128] = {0};
    if (read_text_file("/sys/devices/system/clocksource/clocksource0/available_clocksource", avail, sizeof(avail)) != 0) {
        printf("FAIL:CLOCKS:cannot read available_clocksource: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }
    (void)read_text_file("/sys/devices/system/clocksource/clocksource0/current_clocksource", current, sizeof(current));

    char rtc_buf[64] = {0};
    if (read_text_file("/sys/class/rtc/rtc0/since_epoch", rtc_buf, sizeof(rtc_buf)) != 0) {
        printf("FAIL:CLOCKS:cannot read rtc0/since_epoch: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }
    long long rtc_epoch = atoll(rtc_buf);
    long long delta = rtc_epoch - EXPECTED_RTC_EPOCH;
    if (delta < 0) delta = -delta;

    printf("INFO: CLOCKS delta_ns=%lld avail=[%s] current=[%s] rtc_epoch=%lld\n",
           (long long)(prev_ns - first_ns), avail, current, rtc_epoch);
    fflush(stdout);

    if (!strstr(avail, "acpi_pm") && !strstr(avail, "tsc") && !strstr(avail, "hpet")) {
        printf("FAIL:CLOCKS:unexpected available_clocksource=[%s]\n", avail);
        fflush(stdout);
        return -1;
    }
    if (delta > 60) {
        printf("FAIL:CLOCKS:rtc0 epoch %lld differs from expected %lld by %lld s\n",
               rtc_epoch, (long long)EXPECTED_RTC_EPOCH, delta);
        fflush(stdout);
        return -1;
    }

    emit_line("PASS:CLOCKS");
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int test_vsock(void) {
    int fd = -1;
    for (int attempt = 0; attempt < 20; attempt++) {
        fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd >= 0) break;
        usleep(100000);
    }
    if (fd < 0) {
        printf("FAIL:VSOCK:socket(AF_VSOCK) failed: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = VSOCK_PORT;

    int connected = 0;
    for (int attempt = 0; attempt < 30; attempt++) {
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            connected = 1;
            break;
        }
        int err = errno;
        if (attempt == 29) {
            printf("FAIL:VSOCK:connect(cid=2, port=%u) failed: %s\n", VSOCK_PORT, strerror(err));
            fflush(stdout);
            close(fd);
            return -1;
        }
        usleep(100000);
    }
    if (!connected) {
        close(fd);
        return -1;
    }

    const size_t banner_len = strlen(VSOCK_BANNER);
    const size_t total_len = banner_len + VSOCK_PAYLOAD_LEN;
    uint8_t *tx = malloc(total_len);
    uint8_t *rx = malloc(total_len);
    if (!tx || !rx) {
        printf("FAIL:VSOCK:malloc failed\n");
        fflush(stdout);
        close(fd);
        free(tx);
        free(rx);
        return -1;
    }

    memcpy(tx, VSOCK_BANNER, banner_len);
    fill_pattern(tx + banner_len, VSOCK_PAYLOAD_LEN, 73, 0x3C, 5);

    if (write_all(fd, tx, total_len) != 0) {
        printf("FAIL:VSOCK:write_all(%zu) failed: %s\n", total_len, strerror(errno));
        fflush(stdout);
        close(fd);
        free(tx);
        free(rx);
        return -1;
    }

    if (read_all(fd, rx, total_len) != 0) {
        printf("FAIL:VSOCK:read_all(%zu) failed: %s\n", total_len, strerror(errno));
        fflush(stdout);
        close(fd);
        free(tx);
        free(rx);
        return -1;
    }

    close(fd);

    if (memcmp(tx, rx, total_len) != 0) {
        for (size_t i = 0; i < total_len; i++) {
            if (tx[i] != rx[i]) {
                printf("FAIL:VSOCK:echo mismatch at byte %zu (tx=0x%02x rx=0x%02x)\n",
                       i, tx[i], rx[i]);
                break;
            }
        }
        fflush(stdout);
        free(tx);
        free(rx);
        return -1;
    }

    free(tx);
    free(rx);
    emit_line("PASS:VSOCK");
    return 0;
}

static int find_virtio_net_iface(char *out_name, size_t cap, int timeout_ms) {
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += 50) {
        DIR *dir = opendir("/sys/class/net");
        if (dir) {
            struct dirent *ent;
            while ((ent = readdir(dir)) != NULL) {
                const char *name = ent->d_name;
                if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
                    strcmp(name, "lo") == 0) {
                    continue;
                }
                if (strncmp(name, "eth", 3) == 0 || strncmp(name, "en", 2) == 0) {
                    snprintf(out_name, cap, "%s", name);
                    closedir(dir);
                    return 0;
                }
            }
            closedir(dir);
        }
        usleep(50000);
    }
    return -1;
}

static int test_virtio_net(void) {
    char ifname[IFNAMSIZ] = {0};
    if (find_virtio_net_iface(ifname, sizeof(ifname), 5000) != 0) {
        printf("FAIL:VIRTIO_NET:no eth*/en* interface appeared in /sys/class/net\n");
        fflush(stdout);
        return -1;
    }

    char addr_path[128];
    char mac_str[64] = {0};
    snprintf(addr_path, sizeof(addr_path), "/sys/class/net/%s/address", ifname);
    if (read_text_file(addr_path, mac_str, sizeof(mac_str)) != 0) {
        printf("FAIL:VIRTIO_NET:cannot read %s: %s\n", addr_path, strerror(errno));
        fflush(stdout);
        return -1;
    }
    printf("INFO: VIRTIO_NET iface=%s mac=%s\n", ifname, mac_str);
    fflush(stdout);
    if (strcmp(mac_str, VIRTIO_NET_EXPECTED_MAC) != 0) {
        printf("FAIL:VIRTIO_NET:expected mac %s, got %s\n",
               VIRTIO_NET_EXPECTED_MAC, mac_str);
        fflush(stdout);
        return -1;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(VIRTIO_NET_ETHERTYPE));
    if (sock < 0) {
        printf("FAIL:VIRTIO_NET:socket(AF_PACKET) failed: %s\n", strerror(errno));
        fflush(stdout);
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) != 0) {
        printf("FAIL:VIRTIO_NET:SIOCGIFFLAGS(%s) failed: %s\n", ifname, strerror(errno));
        fflush(stdout);
        close(sock);
        return -1;
    }
    ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
    if (ioctl(sock, SIOCSIFFLAGS, &ifr) != 0) {
        printf("FAIL:VIRTIO_NET:SIOCSIFFLAGS(%s) failed: %s\n", ifname, strerror(errno));
        fflush(stdout);
        close(sock);
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) != 0) {
        printf("FAIL:VIRTIO_NET:SIOCGIFINDEX(%s) failed: %s\n", ifname, strerror(errno));
        fflush(stdout);
        close(sock);
        return -1;
    }
    int ifindex = ifr.ifr_ifindex;

    char carrier_path[128];
    snprintf(carrier_path, sizeof(carrier_path), "/sys/class/net/%s/carrier", ifname);
    for (int wait_ms = 0; wait_ms < 2000; wait_ms += 20) {
        char carrier[16] = {0};
        if (read_text_file(carrier_path, carrier, sizeof(carrier)) == 0 &&
            strcmp(carrier, "1") == 0) {
            break;
        }
        usleep(20000);
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(VIRTIO_NET_ETHERTYPE);
    sll.sll_ifindex = ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
        printf("FAIL:VIRTIO_NET:bind(ifindex=%d) failed: %s\n", ifindex, strerror(errno));
        fflush(stdout);
        close(sock);
        return -1;
    }

    static const uint8_t guest_mac[6] = {0x02, 0x50, 0x52, 0x4f, 0x50, 0x01};
    static const uint8_t host_mac[6]  = {0x02, 0x50, 0x52, 0x4f, 0x50, 0xfe};

    uint8_t tx[1518];
    uint8_t expected[1518];
    uint8_t rx[2048];

    for (int i = 0; i < VIRTIO_NET_FRAME_COUNT; i++) {
        size_t payload_len = (i == 15 || i == VIRTIO_NET_FRAME_COUNT - 1)
            ? 1400U
            : (46U + (size_t)i * 40U);
        size_t frame_len = 14U + payload_len;

        memcpy(tx, host_mac, 6);
        memcpy(tx + 6, guest_mac, 6);
        tx[12] = (uint8_t)((VIRTIO_NET_ETHERTYPE >> 8) & 0xffU);
        tx[13] = (uint8_t)(VIRTIO_NET_ETHERTYPE & 0xffU);
        tx[14] = (uint8_t)(0xA0U + (uint32_t)i);
        tx[15] = (uint8_t)i;
        fill_pattern(tx + 16, payload_len - 2U, 29U + (uint32_t)i * 7U, 0x11U + (uint32_t)i, 3U);

        memcpy(expected, guest_mac, 6);
        memcpy(expected + 6, host_mac, 6);
        expected[12] = tx[12];
        expected[13] = tx[13];
        memcpy(expected + 14, tx + 14, payload_len);
        expected[14] ^= VIRTIO_NET_MAGIC_XOR;

        ssize_t sent = send(sock, tx, frame_len, 0);
        if (sent != (ssize_t)frame_len) {
            printf("FAIL:VIRTIO_NET:frame %d send(%zu) returned %zd: %s\n",
                   i, frame_len, sent, strerror(errno));
            fflush(stdout);
            close(sock);
            return -1;
        }

        int got_reply = 0;
        struct timespec start_ts, now_ts;
        clock_gettime(CLOCK_MONOTONIC, &start_ts);
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &now_ts);
            long elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000L +
                              (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000L;
            if (elapsed_ms >= 5000L) {
                break;
            }
            struct pollfd pfd;
            pfd.fd = sock;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, (int)(5000L - elapsed_ms));
            if (prc < 0) {
                if (errno == EINTR) continue;
                printf("FAIL:VIRTIO_NET:frame %d poll failed: %s\n", i, strerror(errno));
                fflush(stdout);
                close(sock);
                return -1;
            }
            if (prc == 0) {
                break;
            }

            struct sockaddr_ll from;
            socklen_t from_len = sizeof(from);
            ssize_t rlen = recvfrom(sock, rx, sizeof(rx), 0,
                                    (struct sockaddr *)&from, &from_len);
            if (rlen < 0) {
                if (errno == EINTR) continue;
                printf("FAIL:VIRTIO_NET:frame %d recvfrom failed: %s\n", i, strerror(errno));
                fflush(stdout);
                close(sock);
                return -1;
            }
            if (from.sll_pkttype == PACKET_OUTGOING) {
                continue;
            }
            if (rlen != (ssize_t)frame_len) {
                printf("FAIL:VIRTIO_NET:frame %d len mismatch (expected=%zu got=%zd)\n",
                       i, frame_len, rlen);
                fflush(stdout);
                close(sock);
                return -1;
            }
            if (memcmp(rx, expected, frame_len) != 0) {
                for (size_t b = 0; b < frame_len; b++) {
                    if (rx[b] != expected[b]) {
                        printf("FAIL:VIRTIO_NET:frame %d byte %zu mismatch (expected=0x%02x got=0x%02x)\n",
                               i, b, expected[b], rx[b]);
                        break;
                    }
                }
                fflush(stdout);
                close(sock);
                return -1;
            }
            got_reply = 1;
            break;
        }

        if (!got_reply) {
            printf("FAIL:VIRTIO_NET:frame %d timed out waiting for echoed reply\n", i);
            fflush(stdout);
            close(sock);
            return -1;
        }
    }

    close(sock);
    printf("INFO: VIRTIO_NET verified %d frames (including 1400-byte payload)\n",
           VIRTIO_NET_FRAME_COUNT);
    fflush(stdout);
    emit_line("PASS:VIRTIO_NET");
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);

    struct utsname u;
    if (uname(&u) == 0) {
        printf("INFO: guest init pid=%d kernel=%s %s\n", (int)getpid(), u.sysname, u.release);
        fflush(stdout);
    }
    if (getpid() != 1) {
        printf("FAIL:BOOT:expected pid 1, got %d\n", (int)getpid());
        fflush(stdout);
    } else {
        emit_line("PASS:BOOT");
    }

    (void)test_smp();
    (void)test_clocks();

    (void)load_modules();
    quiet_console_printk();

    (void)test_block_device("VIRTIO_BLK", "/dev/vda", 31, 0xA5, 4, 53, 0x5A, 3);
    (void)test_block_device("NVME", "/dev/nvme0n1", 41, 0xC3, 4, 67, 0x3C, 3);
    (void)test_vsock();
    (void)test_virtio_net();

    emit_line("PASS:POWEROFF");
    sync();
    reboot(LINUX_REBOOT_CMD_POWER_OFF);

    // Fallback in case poweroff returns.
    for (;;) {
        pause();
    }
}
"#;

    let src_path = tmpdir.join("init.c");
    let bin_path = tmpdir.join("init");
    std::fs::write(&src_path, c_src).expect("write init.c");

    let out = Command::new("gcc")
        .args(["-O2", "-static", "-Wall", "-Wextra", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .output()
        .expect("invoke gcc -static");
    assert!(
        out.status.success(),
        "gcc failed to compile guest /init:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    std::fs::read(&bin_path).expect("read compiled /init")
}

/// Relocate Propolis's generated ACPI tables (`etc/acpi/tables`,
/// `etc/acpi/rsdp`) by executing the QEMU `TableLoader` command stream
/// produced by `fwcfg::formats::AcpiTablesBuilder`.
fn relocate_and_install_acpi(
    machine: &Machine,
    tables_entry: &Entry,
    rsdp_entry: &Entry,
    loader_entry: &Entry,
) {
    let Entry::Bytes(tables_bytes) = tables_entry else {
        panic!("expected Entry::Bytes for etc/acpi/tables");
    };
    let Entry::Bytes(rsdp_bytes) = rsdp_entry else {
        panic!("expected Entry::Bytes for etc/acpi/rsdp");
    };
    let Entry::Bytes(loader_bytes) = loader_entry else {
        panic!("expected Entry::Bytes for etc/table-loader");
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
    assert_eq!(loader_bytes.len() % CMD_SIZE, 0);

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
                    1 => ACPI_TABLES_GPA,
                    // AllocZone::FSeg
                    2 => RSDP_GPA,
                    other => panic!("unexpected TableLoader zone {other}"),
                };
                assert_eq!(gpa % align.max(1), 0);
                gpas.insert(file, gpa);
            }
            // AddPointer
            2 => {
                let dest_file = parse_cstr(&cmd[4..4 + FILESZ]);
                let src_file = parse_cstr(&cmd[4 + FILESZ..4 + 2 * FILESZ]);
                let offset = u32::from_le_bytes(
                    cmd[4 + 2 * FILESZ..4 + 2 * FILESZ + 4].try_into().unwrap(),
                ) as usize;
                let size = cmd[4 + 2 * FILESZ + 4] as usize;
                let src_gpa = *gpas.get(&src_file).expect("src_file allocated");
                let buf = files.get_mut(&dest_file).expect("dest_file exists");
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
                    other => panic!("unexpected AddPointer size {other}"),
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
                    cmd[4 + FILESZ + 8..4 + FILESZ + 12].try_into().unwrap(),
                ) as usize;
                let buf = files.get_mut(&file).expect("checksum file exists");
                let sum = buf[start..start + length]
                    .iter()
                    .fold(0u8, |acc, &b| acc.wrapping_add(b));
                buf[result_offset] = buf[result_offset].wrapping_sub(sum);
            }
            other => panic!("unexpected TableLoader command {other}"),
        }
    }

    let tables = files.get("etc/acpi/tables").unwrap();
    let rsdp = files.get("etc/acpi/rsdp").unwrap();
    assert!(
        (tables.len() as u64) <= ACPI_TABLES_SIZE,
        "ACPI tables blob ({}) exceeds reserved region",
        tables.len()
    );
    write_ram(machine, *gpas.get("etc/acpi/tables").unwrap(), tables);
    write_ram(machine, *gpas.get("etc/acpi/rsdp").unwrap(), rsdp);
}

fn setup_bsp_linux_boot(
    bsp: &Vcpu,
    kernel_load_addr: u64,
    zero_page_addr: u64,
    gdt_addr: u64,
) {
    use propolis::bhyve_api::{seg_desc, vm_reg_name, VRS_RUN};

    bsp.set_run_state(VRS_RUN, None).unwrap();
    // CR0: PE | ET (protected mode, paging disabled)
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_CR0, 0x11).unwrap();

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
        &seg_desc { base: gdt_addr, limit: 0x1f, access: 0 },
    )
    .unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RIP, kernel_load_addr).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RSP, 0x7000).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RFLAGS, 0x2).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RSI, zero_page_addr).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBP, 0).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RDI, 0).unwrap();
    bsp.set_reg(vm_reg_name::VM_REG_GUEST_RBX, 0).unwrap();
}

fn run_vcpu_loop(vcpu: Arc<Vcpu>, stop: Arc<AtomicBool>, deadline: Instant) {
    let mut entry = VmEntry::Run;
    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        let exit = vcpu.run(&entry, false).expect("vcpu.run");
        if matches!(exit.kind, VmExitKind::Suspended(_)) {
            stop.store(true, Ordering::SeqCst);
            break;
        }
        entry = vcpu.process_vmexit(&exit).unwrap_or_else(|| match exit.kind {
            VmExitKind::Bogus => VmEntry::Run,
            VmExitKind::Inout(pio) => {
                VmEntry::InoutFulfill(exits::InoutRes::emulate_failed(&pio))
            }
            VmExitKind::Mmio(mmio) => {
                VmEntry::MmioFulfill(exits::MmioRes::emulate_failed(&mmio))
            }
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
            other => panic!(
                "vcpu {} unexpected VM exit at rip={:#x}: {:?}",
                vcpu.id, exit.rip, other
            ),
        });
    }
}

/// Full real Linux kernel + userspace conformance suite exercising:
/// - Real Linux x86_64 kernel boot into PID 1 `/init`
/// - Propolis ACPI tables (RSDP/XSDT/FADT/MADT/DSDT/SSDT) + 2-vCPU SMP
/// - Monotonic clocks, hardware clocksource, and MC146818 RTC time
/// - `PciVirtioBlock` read/write/fsync + host backing file verification
/// - `PciNvme` read/write/fsync + host backing file verification
/// - `PciVirtioSock` bidirectional 64 KiB+ streaming over host TCP proxy
/// - `PciVirtioTap` raw Ethernet echo via Linux `virtio_net` over a socketpair
/// - Clean ACPI S5 poweroff (`reboot(LINUX_REBOOT_CMD_POWER_OFF)`)
#[test]
fn kvm_linux_guest_full_conformance() {
    if !have_kvm() {
        eprintln!(
            "skipping kvm_linux_guest_full_conformance: /dev/kvm unavailable"
        );
        return;
    }
    let Some(kernel_dir) = find_host_kernel_dir() else {
        eprintln!(
            "skipping kvm_linux_guest_full_conformance: no host kernel found"
        );
        return;
    };
    eprintln!("Using host Linux kernel dir: {}", kernel_dir.display());

    let tmpdir = tempfile::tempdir().expect("create tempdir");
    let init_bin = compile_guest_init(tmpdir.path());

    // Collect any modular drivers needed by our guest tests.
    let modules = collect_kernel_modules(
        &kernel_dir,
        &[
            "virtio",
            "virtio_ring",
            "virtio_pci",
            "virtio_blk",
            "nvme",
            "vmw_vsock_virtio_transport",
            "virtio_net",
            "af_packet",
        ],
    );
    eprintln!(
        "Bundling {} loadable kernel modules into initramfs: {:?}",
        modules.len(),
        modules.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>()
    );

    // Build in-memory newc cpio initramfs.
    let mut cpio = NewcCpio::new();
    cpio.add_dir("dev");
    cpio.add_dir("proc");
    cpio.add_dir("sys");
    cpio.add_dir("modules");
    cpio.add_file("init", 0o755, &init_bin);
    let mut load_list = String::new();
    for (name, bytes) in &modules {
        let path = format!("modules/{name}");
        cpio.add_file(&path, 0o644, bytes);
        load_list.push_str(&format!("/{path}\n"));
    }
    cpio.add_file("modules/load.list", 0o644, load_list.as_bytes());
    let initrd = cpio.finish();
    eprintln!("Built initramfs cpio: {} bytes", initrd.len());

    // Read bzImage kernel.
    let kernel =
        std::fs::read(kernel_dir.join("vmlinuz")).expect("read vmlinuz");
    assert_eq!(&kernel[0x202..0x206], b"HdrS", "valid bzImage header");
    let setup_sects = match kernel[0x1f1] {
        0 => 4usize,
        n => usize::from(n),
    };
    let payload_off = (setup_sects + 1) * 512;
    let payload = &kernel[payload_off..];
    let init_size =
        u32::from_le_bytes(kernel[0x260..0x264].try_into().unwrap()) as u64;

    // Create tokio runtime for Propolis block backends.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let _rt_guard = rt.enter();

    let log = discard_log();

    // Create 2-vCPU 256 MiB KVM Machine with full address space layout.
    let machine = Builder::new("kvm-linux-conformance", CreateOpts::default())
        .unwrap()
        .max_cpus(2)
        .unwrap()
        .add_mem_region(0, GUEST_MEM_SIZE, "lowmem")
        .unwrap()
        .add_rom_region(ROM_BASE, ROM_SIZE, "bootrom")
        .unwrap()
        .add_mmio_region(0xc000_0000, 0x2000_0000, "dev32")
        .unwrap()
        .add_mmio_region(0xe000_0000, 0x1000_0000, "pcicfg")
        .unwrap()
        .add_mmio_region(
            0x1_0000_0000,
            vmm::MAX_PHYSMEM - 0x1_0000_0000,
            "dev64",
        )
        .unwrap()
        .finalize()
        .unwrap();

    // Attach I440FX + PIIX3 LPC/PM chipset.
    let halted = Arc::new(AtomicBool::new(false));
    let halted_c = halted.clone();
    let power_pin = Arc::new(FuncPin::new(Box::new(move |rising| {
        if rising {
            halted_c.store(true, Ordering::SeqCst);
        }
    })));
    let reset_pin = Arc::new(FuncPin::new(Box::new(|_| {})));

    let pci_topo =
        pci::topology::Builder::new().finish(&machine).unwrap().topology;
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

    lpc.rtc.memsize_to_nvram(GUEST_MEM_SIZE as u32, 0).unwrap();
    lpc.rtc.set_time(Duration::from_secs(EXPECTED_RTC_EPOCH)).unwrap();

    let hpet = BhyveHpet::create(machine.hdl.clone());

    // COM1 UART.
    let com1 = LpcUart::new(lpc.irq_pin(ibmpc::IRQ_COM1).unwrap());
    com1.set_autodiscard(false);
    com1.attach(&machine.bus_pio, ibmpc::PORT_COM1);

    let serial_out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let serial_c = serial_out.clone();
    let com1_c = com1.clone();
    Source::set_notifier(
        com1.as_ref(),
        Some(Box::new(move |_| {
            let mut buf = serial_c.lock().unwrap();
            while let Some(b) = com1_c.read() {
                buf.push(b);
            }
        })),
    );

    // PS/2 Controller.
    let ps2 = PS2Ctrl::create();
    ps2.attach(
        &machine.bus_pio,
        lpc.irq_pin(ibmpc::IRQ_PS2_PRI).unwrap(),
        lpc.irq_pin(ibmpc::IRQ_PS2_AUX).unwrap(),
        hb.reset_pin(),
    );

    // Backing temp files for VirtIO-Block and NVMe (1 MiB each).
    let vda_path = tmpdir.path().join("vda.img");
    {
        let f = std::fs::File::create(&vda_path).unwrap();
        f.set_len(MB as u64).unwrap();
    }
    let nvme_path = tmpdir.path().join("nvme.img");
    {
        let f = std::fs::File::create(&nvme_path).unwrap();
        f.set_len(MB as u64).unwrap();
    }

    let vda_backend = block::FileBackend::create(
        &vda_path,
        block::BackendOpts {
            block_size: Some(512),
            read_only: Some(false),
            skip_flush: Some(false),
        },
        NonZeroUsize::new(2).unwrap(),
        log.clone(),
    )
    .unwrap();
    let vioblk = PciVirtioBlock::new(0x100);
    block::attach(&vioblk.block_attach, vda_backend.attachment()).unwrap();
    let vda_bdf = pci::Bdf::new(0, 4, 0).unwrap();
    hb.pci_attach(vda_bdf, vioblk.clone(), lpc.route_lintr(vda_bdf));

    let nvme_backend = block::FileBackend::create(
        &nvme_path,
        block::BackendOpts {
            block_size: Some(512),
            read_only: Some(false),
            skip_flush: Some(false),
        },
        NonZeroUsize::new(2).unwrap(),
        log.clone(),
    )
    .unwrap();
    let nvme_dev =
        PciNvme::create(b"PROPOLIS-NVME-000001", Some(8), true, log.clone());
    block::attach(&nvme_dev.block_attach, nvme_backend.attachment()).unwrap();
    let nvme_bdf = pci::Bdf::new(0, 5, 0).unwrap();
    hb.pci_attach(nvme_bdf, nvme_dev.clone(), lpc.route_lintr(nvme_bdf));

    // Host echo listener for VirtIO-Vsock port 5000.
    let vsock_listener =
        TcpListener::bind("127.0.0.1:0").expect("bind vsock echo listener");
    let vsock_addr = vsock_listener.local_addr().unwrap();
    let vsock_echo_done = Arc::new(AtomicBool::new(false));
    let vsock_echo_done_c = vsock_echo_done.clone();
    let vsock_host_stop = Arc::new(AtomicBool::new(false));
    let vsock_host_stop_c = vsock_host_stop.clone();
    vsock_listener.set_nonblocking(true).unwrap();

    let echo_thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !vsock_host_stop_c.load(Ordering::SeqCst)
            && Instant::now() < deadline
        {
            match vsock_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(20)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(20)))
                        .unwrap();
                    let mut buf = vec![0u8; VSOCK_TOTAL_LEN];
                    stream
                        .read_exact(&mut buf)
                        .expect("vsock host echo read_exact");
                    assert_eq!(
                        &buf[..VSOCK_BANNER.len()],
                        VSOCK_BANNER,
                        "vsock host received expected banner"
                    );
                    stream.write_all(&buf).expect("vsock host echo write_all");
                    stream.flush().unwrap();
                    vsock_echo_done_c.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("vsock listener accept error: {e}"),
            }
        }
    });

    let vsock_dev = PciVirtioSock::new(
        256,
        GuestCid::try_from(3).unwrap(),
        log.clone(),
        vec![VsockPortMapping::new(VSOCK_TEST_PORT, vsock_addr)],
    );
    let vsock_bdf = pci::Bdf::new(0, 6, 0).unwrap();
    hb.pci_attach(vsock_bdf, vsock_dev.clone(), lpc.route_lintr(vsock_bdf));

    // Attach PciVirtioTap backed by a non-privileged Unix datagram socketpair
    // and run a host responder that echoes EtherType 0x88B5 test frames.
    let mut net_fds = [-1i32; 2];
    let sp_rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            net_fds.as_mut_ptr(),
        )
    };
    assert_eq!(
        sp_rc,
        0,
        "socketpair failed: {}",
        std::io::Error::last_os_error()
    );
    let net_dev_fd = unsafe { OwnedFd::from_raw_fd(net_fds[0]) };
    let net_host_fd = unsafe { OwnedFd::from_raw_fd(net_fds[1]) };

    let net_dev =
        PciVirtioTap::from_fd(net_dev_fd, VIRTIO_NET_MAC, 256, log.clone());
    let net_bdf = pci::Bdf::new(0, 7, 0).unwrap();
    hb.pci_attach(net_bdf, net_dev.clone(), lpc.route_lintr(net_bdf));

    let net_echo_count = Arc::new(AtomicUsize::new(0));
    let net_echo_count_c = net_echo_count.clone();
    let net_host_stop = Arc::new(AtomicBool::new(false));
    let net_host_stop_c = net_host_stop.clone();

    let net_thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        let fd = net_host_fd.as_raw_fd();
        let mut buf = [0u8; 2048];
        while !net_host_stop_c.load(Ordering::SeqCst)
            && Instant::now() < deadline
        {
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let prc = unsafe { libc::poll(&mut pfd, 1, 25) };
            if prc <= 0 {
                continue;
            }
            loop {
                let n = unsafe {
                    libc::recv(
                        fd,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    panic!("virtio-net host recv error: {err}");
                }
                let n = n as usize;
                if n < 15 {
                    continue;
                }
                let ethertype = u16::from_be_bytes([buf[12], buf[13]]);
                if ethertype != VIRTIO_NET_ETHERTYPE {
                    continue;
                }

                // Swap dst/src MAC addresses and flip magic payload byte.
                let mut dst_mac = [0u8; 6];
                dst_mac.copy_from_slice(&buf[0..6]);
                buf.copy_within(6..12, 0);
                buf[6..12].copy_from_slice(&dst_mac);
                buf[14] ^= VIRTIO_NET_MAGIC_XOR;

                loop {
                    let sent = unsafe {
                        libc::send(
                            fd,
                            buf.as_ptr().cast::<libc::c_void>(),
                            n,
                            0,
                        )
                    };
                    if sent == n as isize {
                        net_echo_count_c.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    if sent < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline
                        {
                            let mut wpfd = libc::pollfd {
                                fd,
                                events: libc::POLLOUT,
                                revents: 0,
                            };
                            let _ = unsafe { libc::poll(&mut wpfd, 1, 25) };
                            continue;
                        }
                        panic!("virtio-net host send error: {err}");
                    }
                    panic!(
                        "virtio-net host short send: expected {n}, sent {sent}"
                    );
                }
            }
        }
    });

    // Generate Propolis's real ACPI tables (RSDP/XSDT/FADT/MADT/DSDT/SSDT) and
    // expose them both via FwCfg AND relocated directly into guest RAM!
    let mut dev_meta = DeviceMetadataMap::new();
    dev_meta.insert(
        &com1,
        Box::new(LpcUartMetadata::new(1, ibmpc::PORT_COM1, ibmpc::IRQ_COM1)),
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
        pci_window_32: fwcfg::formats::PciWindow::new(0xc000_0000, 0xdfff_ffff)
            .unwrap(),
        pci_window_64: fwcfg::formats::PciWindow::empty(),
        dsdt_generators: &dsdt_generators,
        device_metadata: &dev_meta,
    };
    let acpi_tables = fwcfg::formats::AcpiTablesBuilder::new(&acpi_cfg).build();
    relocate_and_install_acpi(
        &machine,
        &acpi_tables.tables,
        &acpi_tables.rsdp,
        &acpi_tables.table_loader,
    );

    // Populate FwCfg with SMP count, SMBIOS, E820, and ACPI blobs.
    let fwcfg = fwcfg::FwCfg::new();
    fwcfg
        .insert_legacy(fwcfg::LegacyId::SmpCpuCount, Entry::fixed_u32(2))
        .unwrap();
    let mut smb_tables = smbios::Tables::new(0x7f00.into());
    smb_tables
        .add(
            0x0000.into(),
            &smbios::table::Type0 {
                vendor: "Oxide".try_into().unwrap(),
                bios_version: "propolis-kvm-test".try_into().unwrap(),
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
        .insert_named("etc/smbios/smbios-tables", Entry::Bytes(structure_table))
        .unwrap();
    fwcfg
        .insert_named("etc/smbios/smbios-anchor", Entry::Bytes(entry_point))
        .unwrap();
    let mut e820_fwcfg = fwcfg::formats::E820Table::new();
    e820_fwcfg.add_mem(0, GUEST_MEM_SIZE as u64);
    fwcfg.insert_named("etc/e820", e820_fwcfg.finish()).unwrap();
    fwcfg.insert_named("etc/acpi/tables", acpi_tables.tables).unwrap();
    fwcfg.insert_named("etc/acpi/rsdp", acpi_tables.rsdp).unwrap();
    fwcfg.insert_named("etc/table-loader", acpi_tables.table_loader).unwrap();
    fwcfg.attach(&machine.bus_pio, &machine.acc_mem);

    // Start all devices and block backends.
    hb.start().unwrap();
    lpc.start().unwrap();
    pm.start().unwrap();
    hpet.start().unwrap();
    ps2.start().unwrap();
    vioblk.start().unwrap();
    nvme_dev.start().unwrap();
    vsock_dev.start().unwrap();
    net_dev.start().unwrap();
    rt.block_on(Backend::start(vda_backend.as_ref())).unwrap();
    rt.block_on(Backend::start(nvme_backend.as_ref())).unwrap();

    // Emulate firmware ACPI handoff: enable SCI_EN in PIIX3 PM1a_CNT (0xb004)
    // since Propolis FADT V0 advertises smi_cmd=0xb2 without a host SMI
    // handler.
    machine.bus_pio.handle_out(0xb004, 2, 1).unwrap();

    // Emulate firmware PCI BAR assignment for PciVirtioSock (BDF 0:6.0):
    // Propolis's VirtIO socket device exposes PCI class 0x000000
    // (PCI_CLASS_NOT_DEFINED), which Linux's pci setup-bus skips when
    // auto-assigning unassigned BARs without firmware pre-allocation.
    let pci_cfg_write32 = |bdf_dev: u32, reg: u32, val: u32| {
        let addr = 0x8000_0000 | (bdf_dev << 11) | (reg & 0xfc);
        machine.bus_pio.handle_out(0xcf8, 4, addr).unwrap();
        machine.bus_pio.handle_out(0xcfc, 4, val).unwrap();
    };
    pci_cfg_write32(6, 0x10, 0x2001); // BAR0: IO 0x2000..0x21ff
    pci_cfg_write32(6, 0x14, 0xc010_0000); // BAR1: MMIO 8 KiB (MSI-X)
    pci_cfg_write32(6, 0x18, 0xc010_4000); // BAR2: MMIO 16 KiB (Modern VirtIO)
    pci_cfg_write32(6, 0x04, 0x0003); // CMD: IO_EN | MEM_EN

    // Load kernel payload at 1 MiB and initramfs safely above kernel init_size.
    const KERNEL_LOAD_ADDR: u64 = 0x10_0000;
    write_ram(&machine, KERNEL_LOAD_ADDR, payload);

    let initrd_addr = ((KERNEL_LOAD_ADDR + init_size + 0x10_0000) & !0xf_ffff)
        .max(0x0800_0000);
    assert!(
        initrd_addr + (initrd.len() as u64) <= ACPI_TABLES_GPA,
        "initrd ({:#x}..{:#x}) overlaps ACPI tables at {:#x}",
        initrd_addr,
        initrd_addr + initrd.len() as u64,
        ACPI_TABLES_GPA
    );
    write_ram(&machine, initrd_addr, &initrd);

    // Kernel command line at 0x2_0000.
    const CMDLINE_ADDR: u64 = 0x2_0000;
    let cmdline = b"console=ttyS0 earlyprintk=serial,0x3f8,115200 loglevel=7 nokaslr rdinit=/init\0";
    write_ram(&machine, CMDLINE_ADDR, cmdline);

    // Linux x86 boot_params ("zero page") at 0x7000.
    const ZERO_PAGE_ADDR: u64 = 0x7000;
    let mut bp = vec![0u8; 4096];
    let hdr_end = (0x202 + usize::from(kernel[0x201])).min(0x290);
    bp[0x1f1..hdr_end].copy_from_slice(&kernel[0x1f1..hdr_end]);
    bp[0x070..0x078].copy_from_slice(&RSDP_GPA.to_le_bytes()); // acpi_rsdp_addr
    bp[0x210] = 0xff; // type_of_loader = undefined
    bp[0x211] |= 0x81; // LOADED_HIGH | KEEP_SEGMENTS
    bp[0x218..0x21c].copy_from_slice(&(initrd_addr as u32).to_le_bytes());
    bp[0x21c..0x220].copy_from_slice(&(initrd.len() as u32).to_le_bytes());
    bp[0x228..0x22c].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());

    // E820 map:
    //   0: [0x0000_0000, 0x0009_fc00) RAM (type 1)
    //   1: [0x0009_fc00, 0x000a_0000) Reserved (type 2)
    //   2: [0x000e_0000, 0x0010_0000) Reserved / BIOS RSDP (type 2)
    //   3: [0x0010_0000, ACPI_TABLES_GPA) RAM (type 1)
    //   4: [ACPI_TABLES_GPA, GUEST_MEM_SIZE) ACPI Reclaimable (type 3)
    let write_e820 =
        |buf: &mut [u8], idx: usize, addr: u64, size: u64, ty: u32| {
            let off = 0x2d0 + idx * 20;
            buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
            buf[off + 16..off + 20].copy_from_slice(&ty.to_le_bytes());
        };
    bp[0x1e8] = 5;
    write_e820(&mut bp, 0, 0, 0x9fc00, 1);
    write_e820(&mut bp, 1, 0x9fc00, 0x400, 2);
    write_e820(&mut bp, 2, 0xe0000, 0x20000, 2);
    write_e820(&mut bp, 3, 0x10_0000, ACPI_TABLES_GPA - 0x10_0000, 1);
    write_e820(&mut bp, 4, ACPI_TABLES_GPA, ACPI_TABLES_SIZE, 3);
    write_ram(&machine, ZERO_PAGE_ADDR, &bp);

    // Boot GDT at 0x500:
    //   0x00: null, 0x08: null, 0x10: flat 32-bit code, 0x18: flat 32-bit data
    const GDT_ADDR: u64 = 0x500;
    let mut gdt = Vec::new();
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0u64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9a00_0000_ffffu64.to_le_bytes());
    gdt.extend_from_slice(&0x00cf_9200_0000_ffffu64.to_le_bytes());
    write_ram(&machine, GDT_ADDR, &gdt);

    // Initialize both vCPUs (vCPU 0 = BSP, vCPU 1 = AP in wait-for-SIPI).
    machine.vcpu_x86_setup().unwrap();
    for vcpu in machine.vcpus() {
        vcpu.set_cpuid(cpuid_utils::CpuidSet::new(
            propolis_types::CpuidVendor::Amd,
        ))
        .unwrap();
        vcpu.set_default_capabs().unwrap();
    }
    setup_bsp_linux_boot(
        machine.bsp(),
        KERNEL_LOAD_ADDR,
        ZERO_PAGE_ADDR,
        GDT_ADDR,
    );

    // Spawn vCPU execution threads + a watchdog that kicks vCPUs on halt or
    // timeout.
    let deadline = Instant::now() + Duration::from_secs(60);
    let vcpus: Vec<Arc<Vcpu>> = machine.vcpus().into_iter().cloned().collect();
    let vcpu_threads: Vec<_> = vcpus
        .iter()
        .cloned()
        .map(|vcpu| {
            let stop = halted.clone();
            std::thread::spawn(move || run_vcpu_loop(vcpu, stop, deadline))
        })
        .collect();

    while !halted.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    let vm_halted = halted.load(Ordering::SeqCst);
    halted.store(true, Ordering::SeqCst);
    for vcpu in &vcpus {
        let _ = vcpu.barrier();
    }
    for th in vcpu_threads {
        th.join().expect("vcpu thread exited cleanly");
    }

    // Drain any remaining COM1 bytes.
    while let Some(b) = com1.read() {
        serial_out.lock().unwrap().push(b);
    }

    let serial_text =
        String::from_utf8_lossy(&serial_out.lock().unwrap()).into_owned();
    eprintln!(
        "=== Real Linux guest serial output ===\n{serial_text}\n======================================"
    );

    // Shut down host responder threads and Propolis devices cleanly.
    vsock_host_stop.store(true, Ordering::SeqCst);
    echo_thread.join().expect("vsock echo thread joined");
    net_host_stop.store(true, Ordering::SeqCst);
    net_thread.join().expect("virtio-net responder thread joined");

    net_dev.pause();
    vsock_dev.pause();
    vioblk.pause();
    nvme_dev.pause();
    ps2.pause();
    hpet.pause();
    pm.pause();
    lpc.pause();
    hb.pause();

    net_dev.halt();
    vsock_dev.halt();
    vioblk.halt();
    nvme_dev.halt();
    ps2.halt();
    hpet.halt();
    pm.halt();
    lpc.halt();
    hb.halt();
    rt.block_on(vda_backend.stop());
    rt.block_on(nvme_backend.stop());
    vda_backend.attachment().detach();
    nvme_backend.attachment().detach();

    // Verify real Linux kernel driver & subsystem probe evidence.
    for dmesg_marker in [
        "ACPI: Using ACPI (MADT) for SMP configuration information",
        "smp: Brought up 1 node, 2 CPUs",
        "ACPI: PM-Timer IO Port: 0xb008",
        "virtio_blk virtio0: [vda]",
        "nvme nvme0:",
        "NET: Registered PF_VSOCK protocol family",
    ] {
        assert!(
            serial_text.contains(dmesg_marker),
            "missing expected kernel probe message `{dmesg_marker}` in serial output:\n{serial_text}"
        );
    }

    // Verify all guest conformance markers.
    for marker in [
        "PASS:BOOT",
        "PASS:SMP",
        "PASS:CLOCKS",
        "PASS:VIRTIO_BLK",
        "PASS:NVME",
        "PASS:VSOCK",
        "PASS:VIRTIO_NET",
        "PASS:POWEROFF",
    ] {
        assert!(
            serial_text.contains(marker),
            "missing guest conformance marker `{marker}` in serial output:\n{serial_text}"
        );
    }
    assert!(
        !serial_text.contains("FAIL:"),
        "guest reported a failure:\n{serial_text}"
    );
    assert!(
        vm_halted,
        "VM did not cleanly power off via ACPI S5 within timeout"
    );
    assert!(
        vsock_echo_done.load(Ordering::SeqCst),
        "host vsock echo server did not complete exchange"
    );
    let echoed_frames = net_echo_count.load(Ordering::SeqCst);
    assert!(
        echoed_frames >= VIRTIO_NET_FRAME_COUNT,
        "host virtio-net responder echoed {echoed_frames} frames, expected >= {VIRTIO_NET_FRAME_COUNT}"
    );

    // Host-side verification of VirtIO-Block backing file contents.
    let verify_backing_file =
        |path: &Path, label: &str, pat0: &[u8; 4096], pat64k: &[u8; 4096]| {
            let mut f = std::fs::File::open(path).unwrap();
            let mut buf0 = [0u8; 4096];
            let mut buf64k = [0u8; 4096];
            f.seek(SeekFrom::Start(0)).unwrap();
            f.read_exact(&mut buf0).unwrap();
            f.seek(SeekFrom::Start(65536)).unwrap();
            f.read_exact(&mut buf64k).unwrap();
            assert_eq!(
                &buf0, pat0,
                "{label} host backing file mismatch at offset 0"
            );
            assert_eq!(
                &buf64k, pat64k,
                "{label} host backing file mismatch at offset 64 KiB"
            );
        };

    verify_backing_file(
        &vda_path,
        "VIRTIO_BLK",
        &block_pattern(31, 0xA5, 4),
        &block_pattern(53, 0x5A, 3),
    );
    verify_backing_file(
        &nvme_path,
        "NVME",
        &block_pattern(41, 0xC3, 4),
        &block_pattern(67, 0x3C, 3),
    );
}
