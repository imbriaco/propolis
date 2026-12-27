#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Comparative benchmark: Propolis (Linux KVM) vs Cloud Hypervisor.

Runs identical workloads inside the same host Linux kernel + custom static C
initramfs over a real Linux kernel TAP interface (IFF_VNET_HDR) and raw tmpfs
virtio-blk disk. Intended to be invoked inside `unshare -U -r -n` so an
unprivileged user can create and configure `tap0` without root privileges.
"""

import argparse
import ctypes
import fcntl
import glob
import os
import select
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

TUNSETIFF = 0x400454CA
TUNSETPERSIST = 0x400454CB
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
IFF_VNET_HDR = 0x4000

HOST_IP = "10.77.0.1"
GUEST_IP = "10.77.0.2"
GUEST_MAC = "02:50:52:4f:50:01"
TCP_PORT = 9001
UDP_PORT = 9002

GUEST_INIT_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <linux/reboot.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int load_ko(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    long rc = syscall(SYS_finit_module, fd, "", 0);
    close(fd);
    if (rc != 0 && errno != EEXIST) {
        fprintf(stderr, "finit_module(%s) failed: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int read_cmdline(char *buf, size_t sz) {
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sz - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return 0;
}

static int find_net_iface(char *out, size_t out_sz) {
    for (int attempt = 0; attempt < 200; attempt++) {
        DIR *d = opendir("/sys/class/net");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.' || strcmp(de->d_name, "lo") == 0)
                    continue;
                snprintf(out, out_sz, "%s", de->d_name);
                closedir(d);
                return 0;
            }
            closedir(d);
        }
        usleep(10000);
    }
    return -1;
}

static int configure_iface(const char *ifname, const char *ip_str) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);

    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, ip_str, &sin->sin_addr);
    if (ioctl(s, SIOCSIFADDR, &ifr) < 0) {
        perror("SIOCSIFADDR");
        close(s);
        return -1;
    }

    inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
    if (ioctl(s, SIOCSIFNETMASK, &ifr) < 0) {
        perror("SIOCSIFNETMASK");
        close(s);
        return -1;
    }

    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        perror("SIOCGIFFLAGS");
        close(s);
        return -1;
    }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) {
        perror("SIOCSIFFLAGS");
        close(s);
        return -1;
    }
    close(s);
    return 0;
}

static void bench_cpu_and_exits(void) {
    // 1. Pure guest CPU compute
    uint64_t t0 = now_ns();
    volatile uint64_t acc = 0x123456789abcdef0ULL;
    uint64_t x = acc;
    for (uint64_t i = 0; i < 50000000ULL; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    acc = x;
    uint64_t t1 = now_ns();
    printf("METRIC cpu_compute_ms %.3f ms\n", (double)(t1 - t0) / 1e6);

    // 2. CPUID VM-exit latency
    const int cpuid_iters = 200000;
    t0 = now_ns();
    for (int i = 0; i < cpuid_iters; i++) {
        uint32_t eax = 1, ebx = 0, ecx = 0, edx = 0;
        __asm__ volatile("cpuid"
                         : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    }
    t1 = now_ns();
    printf("METRIC cpuid_exit_ns %.1f ns\n",
           (double)(t1 - t0) / (double)cpuid_iters);

    // 3. Userspace PIO VM-exit latency (COM1 LSR 0x3fd read)
    if (ioperm(0x3f8, 8, 1) == 0) {
        const int pio_iters = 50000;
        t0 = now_ns();
        for (int i = 0; i < pio_iters; i++) {
            uint8_t v;
            __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"((uint16_t)0x3fd));
            (void)v;
        }
        t1 = now_ns();
        printf("METRIC pio_uart_lsr_ns %.1f ns\n",
               (double)(t1 - t0) / (double)pio_iters);
    }
    fflush(stdout);
}

struct blk_worker_arg {
    int fd;
    int is_write;
    int ops;
    uint64_t max_blocks;
    uint64_t seed;
};

static void *blk_worker(void *argp) {
    struct blk_worker_arg *a = (struct blk_worker_arg *)argp;
    void *buf = NULL;
    if (posix_memalign(&buf, 4096, 4096) != 0) return NULL;
    memset(buf, 0xA5, 4096);
    uint64_t s = a->seed;
    for (int i = 0; i < a->ops; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        off_t off = (off_t)((s >> 16) % a->max_blocks) * 4096;
        ssize_t r = a->is_write ? pwrite(a->fd, buf, 4096, off)
                                : pread(a->fd, buf, 4096, off);
        if (r != 4096) break;
    }
    free(buf);
    return NULL;
}

static void bench_virtio_blk(void) {
    int fd = -1;
    for (int i = 0; i < 100; i++) {
        fd = open("/dev/vda", O_RDWR | O_DIRECT);
        if (fd >= 0) break;
        usleep(10000);
    }
    if (fd < 0) {
        printf("METRIC blk_error 1 err\n");
        fflush(stdout);
        return;
    }

    const uint64_t disk_bytes = 128ULL * 1024 * 1024;
    const uint64_t max_blocks = disk_bytes / 4096;

    // 1 MiB sequential write + read (warm up disk + measure throughput)
    void *big = NULL;
    if (posix_memalign(&big, 4096, 1024 * 1024) != 0) {
        close(fd);
        return;
    }
    memset(big, 0x5A, 1024 * 1024);

    uint64_t t0 = now_ns();
    for (uint64_t off = 0; off < disk_bytes; off += 1024 * 1024) {
        if (pwrite(fd, big, 1024 * 1024, (off_t)off) != 1024 * 1024) break;
    }
    fdatasync(fd);
    uint64_t t1 = now_ns();
    printf("METRIC blk_seq_write_1m_mbs %.1f MiB/s\n",
           128.0 / ((double)(t1 - t0) / 1e9));

    t0 = now_ns();
    for (uint64_t off = 0; off < disk_bytes; off += 1024 * 1024) {
        if (pread(fd, big, 1024 * 1024, (off_t)off) != 1024 * 1024) break;
    }
    t1 = now_ns();
    printf("METRIC blk_seq_read_1m_mbs %.1f MiB/s\n",
           128.0 / ((double)(t1 - t0) / 1e9));

    // 4 KiB random read QD=1
    const int qd1_ops = 4000;
    uint64_t s = 0xdeadbeef12345678ULL;
    t0 = now_ns();
    for (int i = 0; i < qd1_ops; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        off_t off = (off_t)((s >> 16) % max_blocks) * 4096;
        if (pread(fd, big, 4096, off) != 4096) break;
    }
    t1 = now_ns();
    double dt = (double)(t1 - t0) / 1e9;
    printf("METRIC blk_rand_read_4k_qd1_iops %.0f IOPS\n", qd1_ops / dt);
    printf("METRIC blk_rand_read_4k_qd1_us %.1f us\n",
           ((double)(t1 - t0) / 1e3) / qd1_ops);

    // 4 KiB random write QD=1
    s = 0xcafebabe87654321ULL;
    t0 = now_ns();
    for (int i = 0; i < qd1_ops; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        off_t off = (off_t)((s >> 16) % max_blocks) * 4096;
        if (pwrite(fd, big, 4096, off) != 4096) break;
    }
    t1 = now_ns();
    dt = (double)(t1 - t0) / 1e9;
    printf("METRIC blk_rand_write_4k_qd1_iops %.0f IOPS\n", qd1_ops / dt);
    printf("METRIC blk_rand_write_4k_qd1_us %.1f us\n",
           ((double)(t1 - t0) / 1e3) / qd1_ops);

    // 4 KiB random read & write with 4 concurrent threads
    const int nthreads = 4;
    const int per_thr = 3000;
    pthread_t thrs[4];
    struct blk_worker_arg args[4];

    t0 = now_ns();
    for (int i = 0; i < nthreads; i++) {
        args[i] = (struct blk_worker_arg){fd, 0, per_thr, max_blocks,
                                          (uint64_t)(i + 1) * 0x9e3779b97f4a7c15ULL};
        pthread_create(&thrs[i], NULL, blk_worker, &args[i]);
    }
    for (int i = 0; i < nthreads; i++) pthread_join(thrs[i], NULL);
    t1 = now_ns();
    printf("METRIC blk_rand_read_4k_4t_iops %.0f IOPS\n",
           (double)(nthreads * per_thr) / ((double)(t1 - t0) / 1e9));

    t0 = now_ns();
    for (int i = 0; i < nthreads; i++) {
        args[i] = (struct blk_worker_arg){fd, 1, per_thr, max_blocks,
                                          (uint64_t)(i + 9) * 0x9e3779b97f4a7c15ULL};
        pthread_create(&thrs[i], NULL, blk_worker, &args[i]);
    }
    for (int i = 0; i < nthreads; i++) pthread_join(thrs[i], NULL);
    t1 = now_ns();
    printf("METRIC blk_rand_write_4k_4t_iops %.0f IOPS\n",
           (double)(nthreads * per_thr) / ((double)(t1 - t0) / 1e9));

    free(big);
    close(fd);
    fflush(stdout);
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int connect_host_tcp(void) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(9001);
    inet_pton(AF_INET, "10.77.0.1", &sa.sin_addr);

    for (int attempt = 0; attempt < 50; attempt++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) return -1;
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            return s;
        }
        close(s);
        usleep(50000);
    }
    return -1;
}

static void bench_virtio_net(void) {
    load_ko("/mods/failover.ko");
    load_ko("/mods/net_failover.ko");
    if (load_ko("/mods/virtio_net.ko") != 0) {
        printf("METRIC net_error 1 load\n");
        fflush(stdout);
        return;
    }

    char ifname[IFNAMSIZ];
    if (find_net_iface(ifname, sizeof(ifname)) != 0) {
        printf("METRIC net_error 1 no_iface\n");
        fflush(stdout);
        return;
    }
    if (configure_iface(ifname, "10.77.0.2") != 0) {
        printf("METRIC net_error 1 config\n");
        fflush(stdout);
        return;
    }

    // 1. TCP 64-byte ping-pong RTT (2000 iterations)
    int s = connect_host_tcp();
    if (s < 0) {
        printf("METRIC net_error 1 connect_rtt\n");
        fflush(stdout);
        return;
    }
    uint8_t cmd = 'P';
    send_all(s, &cmd, 1);
    const int rtt_iters = 2000;
    uint64_t *rtts = calloc((size_t)rtt_iters, sizeof(uint64_t));
    uint8_t pkt[64];
    memset(pkt, 0x42, sizeof(pkt));
    // Warmup 50 rounds
    for (int i = 0; i < 50; i++) {
        send_all(s, pkt, sizeof(pkt));
        recv_all(s, pkt, sizeof(pkt));
    }
    for (int i = 0; i < rtt_iters; i++) {
        uint64_t t0 = now_ns();
        if (send_all(s, pkt, sizeof(pkt)) != 0 ||
            recv_all(s, pkt, sizeof(pkt)) != 0) {
            break;
        }
        rtts[i] = now_ns() - t0;
    }
    close(s);
    qsort(rtts, (size_t)rtt_iters, sizeof(uint64_t), cmp_u64);
    printf("METRIC net_tcp_rtt_p50_us %.1f us\n",
           (double)rtts[rtt_iters / 2] / 1e3);
    printf("METRIC net_tcp_rtt_p99_us %.1f us\n",
           (double)rtts[(rtt_iters * 99) / 100] / 1e3);
    free(rtts);
    fflush(stdout);

    // 2. TCP bulk TX (Guest -> Host, 256 MiB)
    const size_t bulk_bytes = 256ULL * 1024 * 1024;
    const size_t chunk = 65536;
    uint8_t *buf = malloc(chunk);
    memset(buf, 0x77, chunk);

    s = connect_host_tcp();
    if (s >= 0) {
        cmd = 'T';
        send_all(s, &cmd, 1);
        uint64_t t0 = now_ns();
        size_t sent = 0;
        while (sent < bulk_bytes) {
            if (send_all(s, buf, chunk) != 0) break;
            sent += chunk;
        }
        uint8_t ack = 0;
        recv_all(s, &ack, 1);
        uint64_t t1 = now_ns();
        close(s);
        double gbps = ((double)sent * 8.0) / (double)(t1 - t0);
        printf("METRIC net_tcp_tx_gbps %.2f Gbps\n", gbps);
    }
    fflush(stdout);

    // 3. TCP bulk RX (Host -> Guest, 256 MiB)
    s = connect_host_tcp();
    if (s >= 0) {
        cmd = 'R';
        send_all(s, &cmd, 1);
        uint64_t t0 = now_ns();
        size_t got = 0;
        while (got < bulk_bytes) {
            ssize_t n = recv(s, buf, chunk, 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            got += (size_t)n;
        }
        uint64_t t1 = now_ns();
        close(s);
        double gbps = ((double)got * 8.0) / (double)(t1 - t0);
        printf("METRIC net_tcp_rx_gbps %.2f Gbps\n", gbps);
    }
    fflush(stdout);

    // 4. UDP 64-byte packet TX rate (50,000 packets)
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    if (us >= 0) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(9002);
        inet_pton(AF_INET, "10.77.0.1", &sa.sin_addr);
        connect(us, (struct sockaddr *)&sa, sizeof(sa));
        const int udp_pkts = 50000;
        uint64_t t0 = now_ns();
        for (int i = 0; i < udp_pkts; i++) {
            send(us, pkt, sizeof(pkt), 0);
        }
        uint64_t t1 = now_ns();
        close(us);
        double kpps = ((double)udp_pkts / ((double)(t1 - t0) / 1e9)) / 1000.0;
        printf("METRIC net_udp_tx_kpps %.1f Kpps\n", kpps);
    }
    free(buf);
    fflush(stdout);
}

int main(void) {
    // Immediate signal for cold boot-to-userspace measurement
    printf("BENCH_INIT_READY\n");
    fflush(stdout);

    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);

    char cmdline[1024] = {0};
    read_cmdline(cmdline, sizeof(cmdline));

    if (strstr(cmdline, "bench=boot") != NULL) {
        printf("BENCH_DONE\n");
        fflush(stdout);
        sync();
        reboot(LINUX_REBOOT_CMD_POWER_OFF);
        for (;;) pause();
    }

    bench_cpu_and_exits();
    bench_virtio_blk();
    bench_virtio_net();

    printf("BENCH_DONE\n");
    fflush(stdout);
    // Brief pause so host can sample VmRSS cleanly before shutdown
    usleep(100000);
    sync();
    reboot(LINUX_REBOOT_CMD_POWER_OFF);
    for (;;) pause();
}
"""


def find_kernel():
    running = os.path.join("/usr/lib/modules", os.uname().release, "vmlinuz")
    candidates = [running] + sorted(
        glob.glob("/usr/lib/modules/*/vmlinuz"), reverse=True
    )
    for k in candidates:
        if not os.path.exists(k):
            continue
        mod_dir = os.path.dirname(k)
        if os.path.exists(os.path.join(mod_dir, "modules.dep")):
            return k, mod_dir
    raise RuntimeError("No Linux kernel + modules found under /usr/lib/modules")


def make_newc_cpio(entries):
    """Build an uncompressed SVR4 newc cpio archive from (path, mode, bytes)."""
    out = bytearray()
    ino = 1
    for name, mode, data in entries:
        name_b = name.encode() + b"\x00"
        hdr = (
            f"070701"
            f"{ino:08X}{mode:08X}{0:08X}{0:08X}"
            f"{1:08X}{0:08X}{len(data):08X}"
            f"{0:08X}{0:08X}{0:08X}{0:08X}"
            f"{len(name_b):08X}{0:08X}"
        ).encode()
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data)
        while len(out) % 4 != 0:
            out.append(0)
        ino += 1
    trailer = b"TRAILER!!!\x00"
    hdr = (
        f"070701{0:08X}{0:08X}{0:08X}{0:08X}{1:08X}{0:08X}{0:08X}"
        f"{0:08X}{0:08X}{0:08X}{0:08X}{len(trailer):08X}{0:08X}"
    ).encode()
    out.extend(hdr)
    out.extend(trailer)
    while len(out) % 4 != 0:
        out.append(0)
    return bytes(out)


def build_initramfs(mod_dir, out_path, tmp_dir):
    init_c = os.path.join(tmp_dir, "init.c")
    init_bin = os.path.join(tmp_dir, "init")
    with open(init_c, "w") as f:
        f.write(GUEST_INIT_C)
    subprocess.run(
        ["gcc", "-O2", "-static", "-pthread", init_c, "-o", init_bin],
        check=True,
    )
    with open(init_bin, "rb") as f:
        init_bytes = f.read()

    entries = [
        ("proc", 0o040755, b""),
        ("sys", 0o040755, b""),
        ("dev", 0o040755, b""),
        ("mods", 0o040755, b""),
        ("init", 0o100755, init_bytes),
    ]

    mod_relpaths = [
        ("failover.ko", "kernel/net/core/failover.ko.zst"),
        ("net_failover.ko", "kernel/drivers/net/net_failover.ko.zst"),
        ("virtio_net.ko", "kernel/drivers/net/virtio_net.ko.zst"),
    ]
    for name, rel in mod_relpaths:
        src = os.path.join(mod_dir, rel)
        if not os.path.exists(src):
            raise RuntimeError(f"Missing kernel module {src}")
        ko_bytes = subprocess.check_output(["zstd", "-dc", src])
        entries.append((f"mods/{name}", 0o100644, ko_bytes))

    cpio = make_newc_cpio(entries)
    with open(out_path, "wb") as f:
        f.write(cpio)


def setup_persistent_tap(ifname="tap0"):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        ifr = struct.pack(
            "16sH22x",
            ifname.encode(),
            IFF_TAP | IFF_NO_PI | IFF_VNET_HDR,
        )
        fcntl.ioctl(fd, TUNSETIFF, ifr)
        fcntl.ioctl(fd, TUNSETPERSIST, 1)
    finally:
        os.close(fd)
    subprocess.run(
        ["ip", "addr", "replace", f"{HOST_IP}/24", "dev", ifname], check=True
    )
    subprocess.run(["ip", "link", "set", ifname, "up"], check=True)


class HostNetServer:
    """Host-side TCP & UDP server bound on 10.77.0.1 for guest net benchmarks."""

    def __init__(self):
        self.stop_event = threading.Event()
        self.udp_received = 0
        self.threads = []

        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind((HOST_IP, TCP_PORT))
        self.tcp_sock.listen(8)
        self.tcp_sock.settimeout(0.2)

        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.udp_sock.bind((HOST_IP, UDP_PORT))
        self.udp_sock.settimeout(0.2)

    def start(self):
        t1 = threading.Thread(target=self._tcp_loop, daemon=True)
        t2 = threading.Thread(target=self._udp_loop, daemon=True)
        t1.start()
        t2.start()
        self.threads = [t1, t2]

    def stop(self):
        self.stop_event.set()
        for t in self.threads:
            t.join(timeout=2)
        self.tcp_sock.close()
        self.udp_sock.close()

    def _tcp_loop(self):
        bulk_bytes = 256 * 1024 * 1024
        tx_chunk = b"\x33" * 65536
        rx_buf = bytearray(65536)
        mv = memoryview(rx_buf)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                cmd = conn.recv(1)
                if cmd == b"P":
                    while True:
                        data = conn.recv(64)
                        if not data:
                            break
                        conn.sendall(data)
                elif cmd == b"T":
                    rem = bulk_bytes
                    while rem > 0:
                        n = conn.recv_into(mv[: min(len(mv), rem)])
                        if n <= 0:
                            break
                        rem -= n
                    conn.sendall(b"K")
                elif cmd == b"R":
                    rem = bulk_bytes
                    while rem > 0:
                        conn.sendall(tx_chunk[: min(len(tx_chunk), rem)])
                        rem -= min(len(tx_chunk), rem)
            except OSError:
                pass
            finally:
                conn.close()

    def _udp_loop(self):
        while not self.stop_event.is_set():
            try:
                data, _ = self.udp_sock.recvfrom(2048)
                if data:
                    self.udp_received += 1
            except socket.timeout:
                continue
            except OSError:
                break


def sample_rss_mib(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return kb / 1024.0
    except OSError:
        return None
    return None


def run_vm(cmd, timeout=90.0):
    t_start = time.monotonic()
    p = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    boot_ms = None
    rss_mib = None
    metrics = {}
    output_lines = []
    buf = b""
    deadline = t_start + timeout

    try:
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([p.stdout], [], [], 0.05)
            if rlist:
                chunk = os.read(p.stdout.fileno(), 4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line_b, buf = buf.split(b"\n", 1)
                    line = line_b.decode(errors="replace").strip("\r")
                    output_lines.append(line)
                    if "BENCH_INIT_READY" in line and boot_ms is None:
                        boot_ms = (time.monotonic() - t_start) * 1000.0
                    elif line.startswith("METRIC "):
                        parts = line.split()
                        if len(parts) >= 4:
                            metrics[parts[1]] = (float(parts[2]), parts[3])
                    elif "BENCH_DONE" in line:
                        rss_mib = sample_rss_mib(p.pid)
            elif p.poll() is not None:
                break
        try:
            p.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            p.terminate()
            p.wait(timeout=5.0)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        err = p.stderr.read().decode(errors="replace")
        p.stdout.close()
        p.stderr.close()

    if boot_ms is None:
        raise RuntimeError(
            f"VM never reached BENCH_INIT_READY!\ncmd={cmd}\n"
            f"stdout_tail={output_lines[-25:]}\nstderr={err[-1000:]}"
        )
    if rss_mib is not None:
        metrics["host_vm_rss_mib"] = (rss_mib, "MiB")
    metrics["boot_to_init_ms"] = (boot_ms, "ms")
    return metrics


def make_propolis_cmd(propolis_bin, kernel, initramfs, disk, tap, cmdline):
    cmd = [
        propolis_bin,
        "--kernel",
        kernel,
        "--initramfs",
        initramfs,
        "--cmdline",
        cmdline,
        "--cpus",
        "2",
        "--memory-mib",
        "512",
        "--queue-size",
        "256",
    ]
    if disk:
        cmd += ["--disk", disk]
    if tap:
        cmd += ["--tap", tap, "--mac", GUEST_MAC]
    return cmd


def make_ch_cmd(ch_bin, kernel, initramfs, disk, tap, cmdline):
    cmd = [
        ch_bin,
        "--kernel",
        kernel,
        "--initramfs",
        initramfs,
        "--cmdline",
        cmdline,
        "--cpus",
        "boot=2",
        "--memory",
        "size=512M",
        "--serial",
        "tty",
        "--console",
        "off",
    ]
    if disk:
        cmd += [
            "--disk",
            f"path={disk},image_type=raw,num_queues=1,queue_size=256",
        ]
    if tap:
        cmd += [
            "--net",
            f"tap={tap},mac={GUEST_MAC},num_queues=2,queue_size=256",
        ]
    return cmd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--propolis-bin",
        default=os.path.abspath("target/release/examples/kvm_bench"),
    )
    ap.add_argument("--ch-bin", default="/usr/bin/cloud-hypervisor-static")
    ap.add_argument("--boot-runs", type=int, default=5)
    ap.add_argument("--bench-runs", type=int, default=3)
    ap.add_argument("--tap", default="tap0")
    args = ap.parse_args()

    assert os.path.exists(args.propolis_bin), f"missing {args.propolis_bin}"
    assert os.path.exists(args.ch_bin), f"missing {args.ch_bin}"

    kernel, mod_dir = find_kernel()
    print(f"Kernel: {kernel}")
    print(f"Propolis: {args.propolis_bin}")
    print(f"Cloud Hypervisor: {args.ch_bin}")

    setup_persistent_tap(args.tap)

    with tempfile.TemporaryDirectory(prefix="propolis-bench-") as tmp:
        initramfs = os.path.join(tmp, "initramfs.cpio")
        build_initramfs(mod_dir, initramfs, tmp)
        disk = os.path.join(tmp, "disk.raw")
        with open(disk, "wb") as f:
            f.truncate(128 * 1024 * 1024)

        net_srv = HostNetServer()
        net_srv.start()

        try:
            boot_cmdline = "console=ttyS0 quiet panic=-1 bench=boot"
            full_cmdline = "console=ttyS0 quiet panic=-1 bench=full"

            results = {"propolis": {}, "cloud-hypervisor": {}}

            # 1. Cold boot-to-init benchmark (N trials each)
            print(f"\n=== Cold Boot-to-/init ({args.boot_runs} runs each) ===")
            for vmm, fn in [
                ("propolis", make_propolis_cmd),
                ("cloud-hypervisor", make_ch_cmd),
            ]:
                bin_path = args.propolis_bin if vmm == "propolis" else args.ch_bin
                samples = []
                for i in range(args.boot_runs):
                    cmd = fn(bin_path, kernel, initramfs, disk, args.tap, boot_cmdline)
                    m = run_vm(cmd, timeout=30.0)
                    samples.append(m["boot_to_init_ms"][0])
                med = statistics.median(samples)
                results[vmm]["boot_to_init_ms"] = (med, "ms")
                print(
                    f"  {vmm:18s}: median={med:.1f} ms  (runs: {[round(x, 1) for x in samples]})"
                )

            # 2. Full compute / exit / virtio-blk / virtio-net benchmark
            print(f"\n=== Full Workload Benchmark ({args.bench_runs} runs each) ===")
            for vmm, fn in [
                ("propolis", make_propolis_cmd),
                ("cloud-hypervisor", make_ch_cmd),
            ]:
                bin_path = args.propolis_bin if vmm == "propolis" else args.ch_bin
                per_metric = {}
                for r in range(args.bench_runs):
                    net_srv.udp_received = 0
                    cmd = fn(bin_path, kernel, initramfs, disk, args.tap, full_cmdline)
                    m = run_vm(cmd, timeout=120.0)
                    m.pop("boot_to_init_ms", None)
                    for k, (val, unit) in m.items():
                        per_metric.setdefault(k, ([], unit))[0].append(val)
                    print(f"  {vmm} run {r+1}/{args.bench_runs} complete")
                for k, (vals, unit) in per_metric.items():
                    results[vmm][k] = (statistics.median(vals), unit)

            # 3. Print comparison table
            order = [
                ("boot_to_init_ms", "lower"),
                ("host_vm_rss_mib", "lower"),
                ("cpu_compute_ms", "lower"),
                ("cpuid_exit_ns", "lower"),
                ("pio_uart_lsr_ns", "lower"),
                ("blk_seq_write_1m_mbs", "higher"),
                ("blk_seq_read_1m_mbs", "higher"),
                ("blk_rand_read_4k_qd1_iops", "higher"),
                ("blk_rand_read_4k_qd1_us", "lower"),
                ("blk_rand_write_4k_qd1_iops", "higher"),
                ("blk_rand_write_4k_qd1_us", "lower"),
                ("blk_rand_read_4k_4t_iops", "higher"),
                ("blk_rand_write_4k_4t_iops", "higher"),
                ("net_tcp_rtt_p50_us", "lower"),
                ("net_tcp_rtt_p99_us", "lower"),
                ("net_tcp_tx_gbps", "higher"),
                ("net_tcp_rx_gbps", "higher"),
                ("net_udp_tx_kpps", "higher"),
            ]

            print("\n" + "=" * 86)
            print(
                f"{'Metric':<30} {'Propolis KVM':>16} {'Cloud-HV v55':>16} {'Propolis/CH':>14} {'Better':>6}"
            )
            print("-" * 86)
            for key, better in order:
                pv = results["propolis"].get(key)
                cv = results["cloud-hypervisor"].get(key)
                if not pv or not cv:
                    continue
                p_val, unit = pv
                c_val, _ = cv
                ratio = p_val / c_val if c_val != 0 else float("nan")
                if better == "higher":
                    winner = "Prop" if p_val >= c_val else "CH"
                else:
                    winner = "Prop" if p_val <= c_val else "CH"
                print(
                    f"{key:<30} {p_val:>10.2f} {unit:<5} {c_val:>10.2f} {unit:<5} {ratio:>12.2f}x {winner:>6}"
                )
            print("=" * 86)
        finally:
            net_srv.stop()


if __name__ == "__main__":
    main()
