// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux TAP-backed VirtIO network device (`PciVirtioTap`).

use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{fence, AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use futures::future::{self, BoxFuture};
use lazy_static::lazy_static;
use slog::{trace, warn, Logger};

use crate::accessors::MemAccessor;
use crate::common::{GuestData, RWOp, ReadOp};
use crate::hw::pci;
use crate::hw::virtio;
use crate::lifecycle::Lifecycle;
use crate::migrate::{
    MigrateCtx, MigrateMulti, MigrateStateError, Migrator, PayloadOffers,
    PayloadOutputs,
};
use crate::util::regmap::RegMap;
use crate::vmm::MemCtx;

use super::bits::{
    VIRTIO_F_EVENT_IDX, VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM,
    VIRTIO_NET_F_GUEST_ECN, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6,
    VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6,
    VIRTIO_NET_F_MAC, VIRTIO_NET_F_MGR_RXBUF, VIRTIO_NET_F_STATUS,
};
use super::pci::{PciVirtio, PciVirtioState};
use super::queue::{self, Chain, VirtQueue, VirtQueues, VqSize};
use super::{VirtioDevice, VqChange};

/// Default number of descriptors in the RX and TX virtqueues.
pub const DEFAULT_QUEUE_SIZE: u16 = 256;

const RX_QUEUE: u16 = 0;
const TX_QUEUE: u16 = 1;

const VIRTIO_F_VERSION_1: u64 = queue::Features::VERSION_1.bits();

const VIRTIO_NET_S_LINK_UP: u16 = 1 << 0;
const VIRTIO_NET_CFG_SIZE: usize = 6 + 2;

const VIRTIO_NET_HDR_LEN_LEGACY: usize = 10;
const VIRTIO_NET_HDR_LEN_V1: usize = 12;

/// Maximum Ethernet/GSO frame size supported on RX/TX (64 KiB IP + headers).
const MAX_FRAME_SIZE: usize = 65568;

/// Maximum RX/TX frames drained per lock/notification batch.
const RX_BATCH_LIMIT: usize = 64;
const TX_BATCH_LIMIT: usize = 64;

// Linux TUN/TAP ioctl and interface flags (verified against <linux/if_tun.h>).
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNGETIFF: libc::c_ulong = 0x8004_54d2;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;

const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;

const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
const TUN_F_TSO6: libc::c_ulong = 0x04;
const TUN_F_TSO_ECN: libc::c_ulong = 0x08;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

impl Default for IfReq {
    fn default() -> Self {
        Self { ifr_name: [0; libc::IFNAMSIZ], ifr_flags: 0, _pad: [0; 22] }
    }
}

/// Open `/dev/net/tun` and attach it to a TAP interface via `TUNSETIFF`.
///
/// Prefers `IFF_VNET_HDR` for zero-strip VirtIO-Net checksum/TSO offloads,
/// falling back to plain `IFF_TAP | IFF_NO_PI` when attaching to an existing
/// persistent TAP interface created without `IFF_VNET_HDR`.
///
/// If `ifname` is empty, the kernel assigns the next available `tapN` name.
fn open_tap(ifname: &str) -> io::Result<(OwnedFd, String, bool)> {
    if ifname.len() >= libc::IFNAMSIZ || ifname.as_bytes().contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid TAP interface name",
        ));
    }

    let raw_fd = unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` is a newly opened, valid file descriptor owned by us.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut ifr = IfReq::default();
    ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;

    let mut has_vnet_hdr = true;
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            TUNSETIFF as libc::Ioctl,
            &mut ifr as *mut IfReq,
        )
    };
    if rc < 0 {
        let first_err = io::Error::last_os_error();
        if first_err.raw_os_error() == Some(libc::EINVAL) {
            // Existing persistent TAP may have been created without IFF_VNET_HDR.
            ifr = IfReq::default();
            ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());
            ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
            let rc2 = unsafe {
                libc::ioctl(
                    fd.as_raw_fd(),
                    TUNSETIFF as libc::Ioctl,
                    &mut ifr as *mut IfReq,
                )
            };
            if rc2 < 0 {
                return Err(io::Error::last_os_error());
            }
            has_vnet_hdr = false;
        } else {
            return Err(first_err);
        }
    }

    let nul_pos =
        ifr.ifr_name.iter().position(|&b| b == 0).unwrap_or(ifr.ifr_name.len());
    let assigned =
        String::from_utf8_lossy(&ifr.ifr_name[..nul_pos]).into_owned();
    Ok((fd, assigned, has_vnet_hdr))
}

/// Probe whether an already-opened fd is a Linux TAP with `IFF_VNET_HDR`.
fn probe_vnet_hdr(fd: RawFd) -> bool {
    let mut ifr = IfReq::default();
    let rc = unsafe {
        libc::ioctl(fd, TUNGETIFF as libc::Ioctl, &mut ifr as *mut _)
    };
    rc == 0 && (ifr.ifr_flags & IFF_VNET_HDR) != 0
}

fn configure_tap_vnet_hdr(
    fd: RawFd,
    hdr_len: usize,
    feat: u64,
) -> io::Result<()> {
    let hdr_sz = hdr_len as libc::c_int;
    let rc = unsafe {
        libc::ioctl(
            fd,
            TUNSETVNETHDRSZ as libc::Ioctl,
            &hdr_sz as *const libc::c_int,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut offloads: libc::c_ulong = 0;
    if (feat & VIRTIO_NET_F_GUEST_CSUM) != 0 {
        offloads |= TUN_F_CSUM;
        if (feat & VIRTIO_NET_F_GUEST_TSO4) != 0 {
            offloads |= TUN_F_TSO4;
        }
        if (feat & VIRTIO_NET_F_GUEST_TSO6) != 0 {
            offloads |= TUN_F_TSO6;
        }
        if (feat & VIRTIO_NET_F_GUEST_ECN) != 0 {
            offloads |= TUN_F_TSO_ECN;
        }
    }
    let rc = unsafe { libc::ioctl(fd, TUNSETOFFLOAD as libc::Ioctl, offloads) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        let rc =
            unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn create_eventfd() -> io::Result<OwnedFd> {
    let fd =
        unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created eventfd owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    let _ = unsafe {
        libc::write(
            fd,
            (&val as *const u64).cast::<libc::c_void>(),
            std::mem::size_of::<u64>(),
        )
    };
}

fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    let _ = unsafe {
        libc::read(
            fd,
            (&mut val as *mut u64).cast::<libc::c_void>(),
            std::mem::size_of::<u64>(),
        )
    };
}

fn read_chain_bytes(chain: &mut Chain, mem: &MemCtx, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let mut done = 0;
    chain.for_remaining_type(true, |addr, len| {
        let mut remain = GuestData::from(&mut buf[done..]);
        if let Some(copied) = mem.read_into(addr, &mut remain, len) {
            let need_more = copied != remain.len();
            done += copied;
            (copied, need_more)
        } else {
            (0, false)
        }
    })
}

fn write_chain_bytes(chain: &mut Chain, mem: &MemCtx, buf: &[u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let mut done = 0;
    chain.for_remaining_type(false, |addr, len| {
        let remain = &buf[done..];
        if let Some(copied) = mem.write_from(addr, remain, len) {
            let need_more = copied != remain.len();
            done += copied;
            (copied, need_more)
        } else {
            (0, false)
        }
    })
}

fn header_len_for_features(feat: u64) -> usize {
    if (feat & VIRTIO_F_VERSION_1) != 0 || (feat & VIRTIO_NET_F_MGR_RXBUF) != 0
    {
        VIRTIO_NET_HDR_LEN_V1
    } else {
        VIRTIO_NET_HDR_LEN_LEGACY
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum WorkerTarget {
    Paused,
    Running,
    Exit,
}

struct WorkerControl {
    target: WorkerTarget,
    running: bool,
}

enum DrainResult {
    WouldBlock,
    NoRxBuffers,
    NotRunning,
    Eof,
}

struct TapShared {
    tap_fd: OwnedFd,
    wake_fd: OwnedFd,
    tx_wake_fd: OwnedFd,
    rx_vq: Arc<VirtQueue>,
    tx_vq: Arc<VirtQueue>,
    acc_mem: MemAccessor,
    has_vnet_hdr: bool,
    hdr_len: AtomicUsize,
    mrg_rxbuf: AtomicBool,
    rx_quiesced: AtomicBool,
    tx_quiesced: AtomicBool,
    tx_worker_running: AtomicBool,
    rx_lock: Mutex<()>,
    tx_lock: Mutex<()>,
    control: Mutex<WorkerControl>,
    cv: Condvar,
    tx_control: Mutex<WorkerControl>,
    tx_cv: Condvar,
    log: Logger,
}

impl TapShared {
    fn is_target_running(&self) -> bool {
        self.control.lock().unwrap().target == WorkerTarget::Running
    }

    fn is_tx_target_running(&self) -> bool {
        self.tx_control.lock().unwrap().target == WorkerTarget::Running
    }

    fn wake(&self) {
        signal_eventfd(self.wake_fd.as_raw_fd());
    }

    fn wake_tx(&self) {
        signal_eventfd(self.tx_wake_fd.as_raw_fd());
    }

    fn write_tap_frame(&self, frame: &[u8]) {
        let fd = self.tap_fd.as_raw_fd();
        loop {
            let rc = unsafe {
                libc::write(
                    fd,
                    frame.as_ptr().cast::<libc::c_void>(),
                    frame.len(),
                )
            };
            if rc >= 0 {
                break;
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock => {
                    trace!(
                        self.log,
                        "virtio-tap: TX EAGAIN, dropping frame";
                        "len" => frame.len(),
                    );
                    break;
                }
                _ => {
                    warn!(
                        self.log,
                        "virtio-tap: TX write failed";
                        "err" => %err,
                        "len" => frame.len(),
                    );
                    break;
                }
            }
        }
    }

    fn drain_tx(&self, tx_buf: &mut [u8], check_running: bool) {
        let mut chain = Chain::with_capacity(16);
        loop {
            if check_running && !self.is_tx_target_running() {
                return;
            }

            let _guard = self.tx_lock.lock().unwrap();
            if self.tx_quiesced.load(Ordering::Acquire) {
                return;
            }
            let Some(mem) = self.acc_mem.access() else {
                return;
            };
            if !self.tx_vq.is_mapped()
                || !(self.tx_vq.is_enabled() || self.tx_vq.is_alive())
            {
                return;
            }

            self.tx_vq.disable_intr(&mem);
            let hdr_len = self.hdr_len.load(Ordering::Acquire);
            let has_vnet_hdr = self.has_vnet_hdr;
            let max_total = hdr_len + MAX_FRAME_SIZE;
            let mut pushed = 0usize;

            for _ in 0..TX_BATCH_LIMIT {
                if self.tx_vq.pop_avail(&mut chain, &mem).is_none() {
                    break;
                }
                let total_len = chain.remain_read_bytes();
                if total_len > hdr_len && total_len <= max_total {
                    let read = read_chain_bytes(
                        &mut chain,
                        &mem,
                        &mut tx_buf[..total_len],
                    );
                    if read == total_len {
                        let payload = if has_vnet_hdr {
                            &tx_buf[..total_len]
                        } else {
                            &tx_buf[hdr_len..total_len]
                        };
                        self.write_tap_frame(payload);
                    } else {
                        warn!(
                            self.log,
                            "virtio-tap: short TX chain read";
                            "expected" => total_len,
                            "read" => read,
                        );
                    }
                } else if total_len > max_total {
                    warn!(
                        self.log,
                        "virtio-tap: dropping oversized TX frame";
                        "len" => total_len - hdr_len,
                    );
                } else {
                    warn!(
                        self.log,
                        "virtio-tap: dropping undersized TX frame";
                        "len" => total_len,
                        "hdr_len" => hdr_len,
                    );
                }

                self.tx_vq.push_used_no_notify(&mut chain, &mem);
                pushed += 1;
            }

            if pushed > 0 {
                self.tx_vq.notify_used(&mem);
            }

            if pushed == TX_BATCH_LIMIT {
                // More frames may be waiting; keep draining without re-arming
                // kick notifications yet.
                continue;
            }

            self.tx_vq.enable_intr(&mem);
            fence(Ordering::SeqCst);
            if self.tx_vq.avail_is_empty(&mem) {
                return;
            }
        }
    }

    fn rx_queue_ready(&self) -> bool {
        let _guard = self.rx_lock.lock().unwrap();
        if self.rx_quiesced.load(Ordering::Acquire) {
            return false;
        }
        let Some(mem) = self.acc_mem.access() else {
            return false;
        };
        if !self.rx_vq.is_mapped()
            || !(self.rx_vq.is_enabled() || self.rx_vq.is_alive())
        {
            return false;
        }
        if !self.rx_vq.avail_is_empty(&mem) {
            return true;
        }
        // Arm RX kick notifications (updating `avail_event` when
        // VIRTIO_F_EVENT_IDX is negotiated) before the worker sleeps on
        // poll(wake_fd), then re-check after a full barrier to avoid lost
        // wakeups.
        self.rx_vq.enable_intr(&mem);
        fence(Ordering::SeqCst);
        !self.rx_vq.avail_is_empty(&mem)
    }

    fn drain_rx(
        &self,
        rx_buf: &mut [u8],
        mrg_chains: &mut Vec<Chain>,
    ) -> DrainResult {
        let mut chain = Chain::with_capacity(16);
        loop {
            if !self.is_target_running() {
                return DrainResult::NotRunning;
            }

            let _guard = self.rx_lock.lock().unwrap();
            if self.rx_quiesced.load(Ordering::Acquire) {
                return DrainResult::NoRxBuffers;
            }
            let Some(mem) = self.acc_mem.access() else {
                return DrainResult::NoRxBuffers;
            };
            if !self.rx_vq.is_mapped()
                || !(self.rx_vq.is_enabled() || self.rx_vq.is_alive())
            {
                return DrainResult::NoRxBuffers;
            }

            self.rx_vq.disable_intr(&mem);
            let hdr_len = self.hdr_len.load(Ordering::Acquire);
            let mrg_rxbuf = self.mrg_rxbuf.load(Ordering::Acquire);
            let mut pushed = 0usize;
            let mut result = None;

            for _ in 0..RX_BATCH_LIMIT {
                if self.rx_vq.avail_is_empty(&mem) {
                    result = Some(DrainResult::NoRxBuffers);
                    break;
                }

                let (read_ptr, read_cap) = if self.has_vnet_hdr {
                    (rx_buf.as_mut_ptr(), hdr_len + MAX_FRAME_SIZE)
                } else {
                    (rx_buf[hdr_len..].as_mut_ptr(), MAX_FRAME_SIZE)
                };

                let rc = unsafe {
                    libc::read(
                        self.tap_fd.as_raw_fd(),
                        read_ptr.cast::<libc::c_void>(),
                        read_cap,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        ErrorKind::Interrupted => continue,
                        ErrorKind::WouldBlock => {
                            result = Some(DrainResult::WouldBlock);
                            break;
                        }
                        _ => {
                            warn!(
                                self.log,
                                "virtio-tap: RX read failed";
                                "err" => %err,
                            );
                            result = Some(DrainResult::WouldBlock);
                            break;
                        }
                    }
                }
                let n = rc as usize;
                if n == 0 {
                    result = Some(DrainResult::Eof);
                    break;
                }

                let total_len = if self.has_vnet_hdr {
                    if n < hdr_len {
                        continue;
                    }
                    n
                } else {
                    rx_buf[..hdr_len].fill(0);
                    hdr_len + n
                };

                if self.rx_vq.pop_avail(&mut chain, &mem).is_none() {
                    result = Some(DrainResult::NoRxBuffers);
                    break;
                }

                if chain.remain_write_bytes() >= total_len {
                    if mrg_rxbuf && hdr_len >= VIRTIO_NET_HDR_LEN_V1 {
                        rx_buf[10..12].copy_from_slice(&1u16.to_le_bytes());
                    }
                    let written = write_chain_bytes(
                        &mut chain,
                        &mem,
                        &rx_buf[..total_len],
                    );
                    if written != total_len {
                        warn!(
                            self.log,
                            "virtio-tap: short RX chain write";
                            "expected" => total_len,
                            "written" => written,
                        );
                    }
                    self.rx_vq.push_used_no_notify(&mut chain, &mem);
                    pushed += 1;
                } else if mrg_rxbuf && hdr_len >= VIRTIO_NET_HDR_LEN_V1 {
                    // Mergeable RX buffers: gather enough chains to fit the
                    // full (e.g. GSO/TSO) frame and stamp `num_buffers`.
                    mrg_chains.clear();
                    let mut cap = chain.remain_write_bytes();
                    mrg_chains.push(std::mem::replace(
                        &mut chain,
                        Chain::with_capacity(16),
                    ));
                    while cap < total_len {
                        let mut extra = Chain::with_capacity(4);
                        if self.rx_vq.pop_avail(&mut extra, &mem).is_none() {
                            break;
                        }
                        cap += extra.remain_write_bytes();
                        mrg_chains.push(extra);
                    }

                    if cap >= total_len {
                        let num_bufs = mrg_chains.len() as u16;
                        rx_buf[10..12].copy_from_slice(&num_bufs.to_le_bytes());
                        let mut off = 0;
                        for c in mrg_chains.iter_mut() {
                            let avail = c.remain_write_bytes();
                            let chunk = (total_len - off).min(avail);
                            let _ = write_chain_bytes(
                                c,
                                &mem,
                                &rx_buf[off..off + chunk],
                            );
                            off += chunk;
                            self.rx_vq.push_used_no_notify(c, &mem);
                        }
                        pushed += mrg_chains.len();
                    } else {
                        trace!(
                            self.log,
                            "virtio-tap: insufficient MRG_RXBUF chains";
                            "avail" => cap,
                            "needed" => total_len,
                        );
                        for c in mrg_chains.iter_mut() {
                            self.rx_vq.push_used_no_notify(c, &mem);
                        }
                        pushed += mrg_chains.len();
                        mrg_chains.clear();
                        result = Some(DrainResult::NoRxBuffers);
                        break;
                    }
                    mrg_chains.clear();
                } else {
                    warn!(
                        self.log,
                        "virtio-tap: RX chain too small for frame";
                        "avail" => chain.remain_write_bytes(),
                        "needed" => total_len,
                    );
                    self.rx_vq.push_used_no_notify(&mut chain, &mem);
                    pushed += 1;
                }
            }

            if pushed > 0 {
                self.rx_vq.notify_used(&mem);
            }

            if let Some(res) = result {
                if matches!(res, DrainResult::NoRxBuffers) {
                    self.rx_vq.enable_intr(&mem);
                    fence(Ordering::SeqCst);
                    if !self.rx_vq.avail_is_empty(&mem) {
                        continue;
                    }
                }
                return res;
            }
        }
    }
}

fn rx_worker_loop(shared: Arc<TapShared>) {
    let mut rx_buf = vec![0u8; VIRTIO_NET_HDR_LEN_V1 + MAX_FRAME_SIZE];
    let mut mrg_chains: Vec<Chain> = Vec::with_capacity(32);
    let mut tap_eof = false;

    loop {
        {
            let mut ctrl = shared.control.lock().unwrap();
            loop {
                match ctrl.target {
                    WorkerTarget::Exit => {
                        ctrl.running = false;
                        shared.cv.notify_all();
                        return;
                    }
                    WorkerTarget::Paused => {
                        if ctrl.running {
                            ctrl.running = false;
                            shared.cv.notify_all();
                        }
                        ctrl = shared.cv.wait(ctrl).unwrap();
                    }
                    WorkerTarget::Running => {
                        if !ctrl.running {
                            ctrl.running = true;
                            shared.cv.notify_all();
                        }
                        break;
                    }
                }
            }
        }

        // Drain the wakeup fd before checking queue/control state so any
        // concurrent wakeup written after this point immediately wakes poll().
        drain_eventfd(shared.wake_fd.as_raw_fd());

        if !shared.is_target_running() {
            continue;
        }

        let mut poll_tap = false;
        if !tap_eof && shared.rx_queue_ready() {
            match shared.drain_rx(&mut rx_buf, &mut mrg_chains) {
                DrainResult::WouldBlock => {
                    poll_tap = shared.rx_queue_ready();
                }
                DrainResult::NoRxBuffers => {
                    poll_tap = false;
                }
                DrainResult::NotRunning => {
                    continue;
                }
                DrainResult::Eof => {
                    tap_eof = true;
                    poll_tap = false;
                }
            }
        }

        if !shared.is_target_running() {
            continue;
        }

        let mut fds = [
            libc::pollfd {
                fd: shared.wake_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: shared.tap_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if poll_tap { 2 } else { 1 };

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                warn!(shared.log, "virtio-tap: poll failed"; "err" => %err);
            }
            continue;
        }

        if poll_tap
            && (fds[1].revents & (libc::POLLHUP | libc::POLLNVAL)) != 0
            && (fds[1].revents & libc::POLLIN) == 0
        {
            tap_eof = true;
        }
    }
}

fn tx_worker_loop(shared: Arc<TapShared>) {
    let mut tx_buf = vec![0u8; VIRTIO_NET_HDR_LEN_V1 + MAX_FRAME_SIZE];

    loop {
        {
            let mut ctrl = shared.tx_control.lock().unwrap();
            loop {
                match ctrl.target {
                    WorkerTarget::Exit => {
                        ctrl.running = false;
                        shared
                            .tx_worker_running
                            .store(false, Ordering::Release);
                        shared.tx_cv.notify_all();
                        return;
                    }
                    WorkerTarget::Paused => {
                        if ctrl.running {
                            ctrl.running = false;
                            shared
                                .tx_worker_running
                                .store(false, Ordering::Release);
                            shared.tx_cv.notify_all();
                        }
                        ctrl = shared.tx_cv.wait(ctrl).unwrap();
                    }
                    WorkerTarget::Running => {
                        if !ctrl.running {
                            ctrl.running = true;
                            shared
                                .tx_worker_running
                                .store(true, Ordering::Release);
                            shared.tx_cv.notify_all();
                        }
                        break;
                    }
                }
            }
        }

        drain_eventfd(shared.tx_wake_fd.as_raw_fd());

        if !shared.is_tx_target_running() {
            continue;
        }

        shared.drain_tx(&mut tx_buf, true);

        if !shared.is_tx_target_running() {
            continue;
        }

        let mut pfd = libc::pollfd {
            fd: shared.tx_wake_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                warn!(shared.log, "virtio-tap: tx poll failed"; "err" => %err);
            }
        }
    }
}

/// VirtIO-Net PCI device backed by a Linux TAP interface.
pub struct PciVirtioTap {
    virtio_state: PciVirtioState,
    pci_state: pci::DeviceState,
    mac: [u8; 6],
    ifname: Option<String>,
    shared: Arc<TapShared>,
    tx_buf: Mutex<Vec<u8>>,
    rx_thread: Mutex<Option<JoinHandle<()>>>,
    tx_thread: Mutex<Option<JoinHandle<()>>>,
}

impl PciVirtioTap {
    /// Open a Linux TAP device via `/dev/net/tun` and wrap it in a
    /// `PciVirtioTap` device.
    pub fn new(
        ifname: &str,
        mac: [u8; 6],
        queue_size: u16,
        log: Logger,
    ) -> io::Result<Arc<Self>> {
        let qsz = VqSize::try_from(queue_size).map_err(|e| {
            io::Error::new(ErrorKind::InvalidInput, e.to_string())
        })?;
        let (tap_fd, assigned, has_vnet_hdr) = open_tap(ifname)?;
        Ok(Self::from_fd_inner(
            tap_fd,
            Some(assigned),
            has_vnet_hdr,
            mac,
            qsz,
            log,
        ))
    }

    /// Construct a `PciVirtioTap` from an already-open TAP (or datagram
    /// socket) file descriptor. Automatically detects `IFF_VNET_HDR` on TAP
    /// fds via `TUNGETIFF`.
    pub fn from_fd(
        tap_fd: OwnedFd,
        mac: [u8; 6],
        queue_size: u16,
        log: Logger,
    ) -> Arc<Self> {
        let qsz = VqSize::new(queue_size);
        let has_vnet_hdr = probe_vnet_hdr(tap_fd.as_raw_fd());
        Self::from_fd_inner(tap_fd, None, has_vnet_hdr, mac, qsz, log)
    }

    fn from_fd_inner(
        tap_fd: OwnedFd,
        ifname: Option<String>,
        has_vnet_hdr: bool,
        mac: [u8; 6],
        qsz: VqSize,
        log: Logger,
    ) -> Arc<Self> {
        if let Err(err) = set_nonblocking(tap_fd.as_raw_fd()) {
            warn!(
                log,
                "virtio-tap: failed to set O_NONBLOCK on fd";
                "err" => %err,
            );
        }

        let wake_fd = create_eventfd().expect("create virtio-tap rx eventfd");
        let tx_wake_fd =
            create_eventfd().expect("create virtio-tap tx eventfd");

        // Two queues: RX (0) and TX (1).
        let queues = VirtQueues::new(&[qsz, qsz]);
        // One MSI-X vector for config space plus one per queue.
        let msix_count = Some(3);
        let (virtio_state, pci_state) = PciVirtioState::new(
            virtio::Mode::Transitional,
            queues,
            msix_count,
            virtio::DeviceId::Network,
            VIRTIO_NET_CFG_SIZE,
        );

        let rx_vq = virtio_state.queues.get(RX_QUEUE).unwrap().clone();
        let tx_vq = virtio_state.queues.get(TX_QUEUE).unwrap().clone();
        let acc_mem =
            pci_state.acc_mem.child(Some("virtio-tap-rx".to_string()));

        let shared = Arc::new(TapShared {
            tap_fd,
            wake_fd,
            tx_wake_fd,
            rx_vq,
            tx_vq,
            acc_mem,
            has_vnet_hdr,
            hdr_len: AtomicUsize::new(VIRTIO_NET_HDR_LEN_LEGACY),
            mrg_rxbuf: AtomicBool::new(false),
            rx_quiesced: AtomicBool::new(false),
            tx_quiesced: AtomicBool::new(false),
            tx_worker_running: AtomicBool::new(false),
            rx_lock: Mutex::new(()),
            tx_lock: Mutex::new(()),
            control: Mutex::new(WorkerControl {
                target: WorkerTarget::Paused,
                running: false,
            }),
            cv: Condvar::new(),
            tx_control: Mutex::new(WorkerControl {
                target: WorkerTarget::Paused,
                running: false,
            }),
            tx_cv: Condvar::new(),
            log,
        });

        Arc::new(Self {
            virtio_state,
            pci_state,
            mac,
            ifname,
            shared,
            tx_buf: Mutex::new(vec![
                0u8;
                VIRTIO_NET_HDR_LEN_V1 + MAX_FRAME_SIZE
            ]),
            rx_thread: Mutex::new(None),
            tx_thread: Mutex::new(None),
        })
    }

    /// Returns whether the backing TAP fd uses `IFF_VNET_HDR` passthrough.
    pub fn has_vnet_hdr(&self) -> bool {
        self.shared.has_vnet_hdr
    }

    /// Returns the kernel TAP interface name if opened via [`Self::new`].
    pub fn ifname(&self) -> Option<&str> {
        self.ifname.as_deref()
    }

    /// Returns the configured MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn apply_features(&self, feat: u64) {
        let hdr_len = header_len_for_features(feat);
        self.shared.hdr_len.store(hdr_len, Ordering::Release);
        self.shared
            .mrg_rxbuf
            .store((feat & VIRTIO_NET_F_MGR_RXBUF) != 0, Ordering::Release);
        self.virtio_state
            .queues
            .set_f_event_idx((feat & VIRTIO_F_EVENT_IDX) != 0);
        if self.shared.has_vnet_hdr {
            if let Err(err) = configure_tap_vnet_hdr(
                self.shared.tap_fd.as_raw_fd(),
                hdr_len,
                feat,
            ) {
                warn!(
                    self.shared.log,
                    "virtio-tap: failed to configure TAP vnet_hdr/offloads";
                    "err" => %err,
                );
            }
        }
    }

    fn net_cfg_read(&self, id: &NetReg, ro: &mut ReadOp) {
        match id {
            NetReg::Mac => ro.write_bytes(&self.mac),
            NetReg::Status => ro.write_u16(VIRTIO_NET_S_LINK_UP),
        }
    }

    fn process_tx(&self) {
        self.shared.tx_quiesced.store(false, Ordering::Release);
        if self.shared.tx_worker_running.load(Ordering::Acquire) {
            self.shared.wake_tx();
        } else {
            let mut tx_buf = self.tx_buf.lock().unwrap();
            self.shared.drain_tx(&mut tx_buf, false);
        }
    }

    fn start_rx_worker(&self) -> io::Result<()> {
        {
            let mut thread_slot = self.rx_thread.lock().unwrap();
            if thread_slot.is_none() {
                let shared = self.shared.clone();
                let handle = thread::Builder::new()
                    .name("virtio-tap-rx".to_string())
                    .spawn(move || rx_worker_loop(shared))?;
                *thread_slot = Some(handle);
            }
        }
        {
            let mut thread_slot = self.tx_thread.lock().unwrap();
            if thread_slot.is_none() {
                let shared = self.shared.clone();
                let handle = thread::Builder::new()
                    .name("virtio-tap-tx".to_string())
                    .spawn(move || tx_worker_loop(shared))?;
                *thread_slot = Some(handle);
            }
        }

        {
            let mut ctrl = self.shared.control.lock().unwrap();
            if ctrl.target != WorkerTarget::Exit {
                ctrl.target = WorkerTarget::Running;
                self.shared.cv.notify_all();
                self.shared.wake();
                let _ctrl = self.shared.cv.wait_while(ctrl, |c| {
                    !c.running && c.target == WorkerTarget::Running
                });
            }
        }
        {
            let mut ctrl = self.shared.tx_control.lock().unwrap();
            if ctrl.target != WorkerTarget::Exit {
                ctrl.target = WorkerTarget::Running;
                self.shared.tx_cv.notify_all();
                self.shared.wake_tx();
                let _ctrl = self.shared.tx_cv.wait_while(ctrl, |c| {
                    !c.running && c.target == WorkerTarget::Running
                });
            }
        }
        Ok(())
    }

    fn pause_rx_worker(&self) {
        {
            let mut ctrl = self.shared.control.lock().unwrap();
            if ctrl.target != WorkerTarget::Exit {
                ctrl.target = WorkerTarget::Paused;
                self.shared.wake();
                self.shared.cv.notify_all();
                let _ctrl = self.shared.cv.wait_while(ctrl, |c| c.running);
            }
        }
        {
            let mut ctrl = self.shared.tx_control.lock().unwrap();
            if ctrl.target != WorkerTarget::Exit {
                ctrl.target = WorkerTarget::Paused;
                self.shared.wake_tx();
                self.shared.tx_cv.notify_all();
                let _ctrl = self.shared.tx_cv.wait_while(ctrl, |c| c.running);
            }
        }
    }

    fn stop_rx_worker(&self) {
        {
            let mut ctrl = self.shared.control.lock().unwrap();
            ctrl.target = WorkerTarget::Exit;
            self.shared.wake();
            self.shared.cv.notify_all();
        }
        {
            let mut ctrl = self.shared.tx_control.lock().unwrap();
            ctrl.target = WorkerTarget::Exit;
            self.shared.wake_tx();
            self.shared.tx_cv.notify_all();
        }
        if let Some(handle) = self.rx_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.tx_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PciVirtioTap {
    fn drop(&mut self) {
        self.stop_rx_worker();
    }
}

impl VirtioDevice for PciVirtioTap {
    fn rw_dev_config(&self, mut rwo: RWOp) {
        NET_DEV_REGS.process(&mut rwo, |id, rwo| match rwo {
            RWOp::Read(ro) => self.net_cfg_read(id, ro),
            RWOp::Write(_) => {
                // Config writes are ignored.
            }
        });
    }

    fn mode(&self) -> virtio::Mode {
        self.virtio_state.mode()
    }

    fn features(&self) -> u64 {
        let mut feat = VIRTIO_NET_F_MAC
            | VIRTIO_NET_F_STATUS
            | VIRTIO_NET_F_MGR_RXBUF
            | VIRTIO_F_EVENT_IDX;
        if self.shared.has_vnet_hdr {
            feat |= VIRTIO_NET_F_CSUM
                | VIRTIO_NET_F_GUEST_CSUM
                | VIRTIO_NET_F_HOST_TSO4
                | VIRTIO_NET_F_HOST_TSO6
                | VIRTIO_NET_F_HOST_ECN
                | VIRTIO_NET_F_GUEST_TSO4
                | VIRTIO_NET_F_GUEST_TSO6
                | VIRTIO_NET_F_GUEST_ECN;
        }
        feat
    }

    fn set_features(&self, feat: u64) -> Result<(), ()> {
        self.apply_features(feat);
        Ok(())
    }

    fn queue_notify(&self, vq: &VirtQueue) {
        match vq.id {
            RX_QUEUE => {
                self.shared.rx_quiesced.store(false, Ordering::Release);
                self.shared.wake();
            }
            TX_QUEUE => {
                self.process_tx();
            }
            _ => {}
        }
    }

    fn queue_change(&self, vq: &VirtQueue, change: VqChange) -> Result<(), ()> {
        match (vq.id, change) {
            (RX_QUEUE, VqChange::Reset) => {
                self.shared.rx_quiesced.store(true, Ordering::Release);
                // Synchronize with any in-flight RX packet delivery before
                // `PciVirtioState` resets the underlying virtqueue.
                let _guard = self.shared.rx_lock.lock().unwrap();
                self.shared
                    .hdr_len
                    .store(VIRTIO_NET_HDR_LEN_LEGACY, Ordering::Release);
                self.shared.mrg_rxbuf.store(false, Ordering::Release);
                self.shared.wake();
            }
            (RX_QUEUE, VqChange::Address) => {
                self.shared.rx_quiesced.store(false, Ordering::Release);
                self.shared.wake();
            }
            (TX_QUEUE, VqChange::Reset) => {
                self.shared.tx_quiesced.store(true, Ordering::Release);
                let _guard = self.shared.tx_lock.lock().unwrap();
                let _buf = self.tx_buf.lock().unwrap();
            }
            (TX_QUEUE, VqChange::Address) => {
                self.shared.tx_quiesced.store(false, Ordering::Release);
                self.shared.wake_tx();
            }
            _ => {}
        }
        Ok(())
    }
}

impl PciVirtio for PciVirtioTap {
    fn virtio_state(&self) -> &PciVirtioState {
        &self.virtio_state
    }

    fn pci_state(&self) -> &pci::DeviceState {
        &self.pci_state
    }
}

impl Lifecycle for PciVirtioTap {
    fn type_name(&self) -> &'static str {
        "pci-virtio-tap"
    }

    fn start(&self) -> anyhow::Result<()> {
        self.start_rx_worker()?;
        Ok(())
    }

    fn pause(&self) {
        self.pause_rx_worker();
    }

    fn paused(&self) -> BoxFuture<'static, ()> {
        Box::pin(future::ready(()))
    }

    fn resume(&self) {
        if let Err(err) = self.start_rx_worker() {
            warn!(
                self.shared.log,
                "virtio-tap: failed to resume RX worker";
                "err" => %err,
            );
        }
    }

    fn reset(&self) {
        self.virtio_state.reset(self);
        self.shared.hdr_len.store(VIRTIO_NET_HDR_LEN_LEGACY, Ordering::Release);
        self.shared.mrg_rxbuf.store(false, Ordering::Release);
        self.virtio_state.queues.set_f_event_idx(false);
    }

    fn halt(&self) {
        self.stop_rx_worker();
    }

    fn migrate(&self) -> Migrator<'_> {
        Migrator::Multi(self)
    }
}

impl MigrateMulti for PciVirtioTap {
    fn export(
        &self,
        output: &mut PayloadOutputs,
        ctx: &MigrateCtx,
    ) -> Result<(), MigrateStateError> {
        <dyn PciVirtio>::export(self, output, ctx)
    }

    fn import(
        &self,
        offer: &mut PayloadOffers,
        ctx: &MigrateCtx,
    ) -> Result<(), MigrateStateError> {
        <dyn PciVirtio>::import(self, offer, ctx)?;
        let feat = self.virtio_state.negotiated_features();
        self.apply_features(feat);
        Ok(())
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum NetReg {
    Mac,
    Status,
}

lazy_static! {
    static ref NET_DEV_REGS: RegMap<NetReg> = {
        let layout = [(NetReg::Mac, 6), (NetReg::Status, 2)];
        RegMap::create_packed(VIRTIO_NET_CFG_SIZE, &layout, None)
    };
}

#[cfg(test)]
mod test {
    use super::*;

    use std::time::{Duration, Instant};

    use crate::common::{GuestAddr, WriteOp, PAGE_SIZE};
    use crate::hw::ids::pci::VENDOR_VIRTIO;
    use crate::hw::pci::Endpoint as PciEndpoint;
    use crate::hw::virtio::pci::Status as VirtioStatus;
    use crate::hw::virtio::testutil::{align_up, QueueLayout, QueueWriter};
    use crate::vmm::mem::PhysMap;

    fn test_logger() -> Logger {
        Logger::root(slog::Discard, slog::o!())
    }

    fn make_socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed: {}", io::Error::last_os_error());
        // SAFETY: Both fds are valid, newly created socket descriptors.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn send_dgram(fd: &OwnedFd, data: &[u8]) {
        let rc = unsafe {
            libc::send(
                fd.as_raw_fd(),
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                0,
            )
        };
        assert_eq!(
            rc,
            data.len() as isize,
            "send failed: {}",
            io::Error::last_os_error()
        );
    }

    fn recv_dgram(fd: &OwnedFd, max_len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; max_len];
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let rc = unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if rc >= 0 {
                buf.truncate(rc as usize);
                return buf;
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::WouldBlock && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            panic!("recv failed: {err}");
        }
    }

    /// Guest memory + mapped RX/TX queues attached to a `PciVirtioTap`.
    struct TapHarness {
        _phys: PhysMap,
        mem_acc: MemAccessor,
        dev: Arc<PciVirtioTap>,
        host_fd: OwnedFd,
        rx_layout: QueueLayout,
        tx_layout: QueueLayout,
        rx_writer: QueueWriter,
        tx_writer: QueueWriter,
        qsize: u16,
    }

    impl TapHarness {
        fn new(mac: [u8; 6], qsize: u16) -> Self {
            let (dev_fd, host_fd) = make_socketpair();
            let dev = PciVirtioTap::from_fd(dev_fd, mac, qsize, test_logger());

            let rx_layout = QueueLayout::new(0, qsize);
            let tx_layout = QueueLayout::new(rx_layout.end, qsize);
            let data_start = tx_layout.end;
            let total_size =
                align_up(data_start + 32 * PAGE_SIZE as u64, PAGE_SIZE as u64)
                    as usize;

            let mut phys = PhysMap::new_test(total_size);
            phys.add_test_mem("tap-test".to_string(), 0, total_size)
                .expect("add test mem");
            let mem_acc = phys.finalize();
            mem_acc.adopt(&dev.pci_state().acc_mem, Some("tap".to_string()));

            let rx_writer = QueueWriter::new(rx_layout, qsize, data_start);
            let tx_writer = QueueWriter::new(
                tx_layout,
                qsize,
                data_start + 16 * PAGE_SIZE as u64,
            );

            let harness = Self {
                _phys: phys,
                mem_acc,
                dev,
                host_fd,
                rx_layout,
                tx_layout,
                rx_writer,
                tx_writer,
                qsize,
            };
            harness.map_queues();
            harness
        }

        fn map_queues(&self) {
            for (qid, layout) in
                [(RX_QUEUE, self.rx_layout), (TX_QUEUE, self.tx_layout)]
            {
                let vq = self.dev.virtio_state().queues.get(qid).unwrap();
                vq.map_virtqueue(
                    layout.desc_base,
                    layout.avail_base,
                    layout.used_base,
                );
                vq.enabled.store(true, Ordering::Release);
                vq.live.store(true, Ordering::Release);

                let mem = self.mem_acc.access().unwrap();
                mem.write(GuestAddr(layout.avail_base), &0u16);
                mem.write(GuestAddr(layout.avail_base + 2), &0u16);
                mem.write(GuestAddr(layout.used_base), &0u16);
                mem.write(GuestAddr(layout.used_base + 2), &0u16);
            }
        }

        fn reset_writers(&mut self) {
            let data_start = self.tx_layout.end;
            self.rx_writer =
                QueueWriter::new(self.rx_layout, self.qsize, data_start);
            self.tx_writer = QueueWriter::new(
                self.tx_layout,
                self.qsize,
                data_start + 16 * PAGE_SIZE as u64,
            );
        }

        fn wait_rx_used(&self, expected: u16) {
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.rx_writer.used_idx(&self.mem_acc) < expected {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for RX used_idx >= {expected} (got {})",
                    self.rx_writer.used_idx(&self.mem_acc)
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn sample_eth_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        // Destination MAC
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        // Source MAC
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0xaa, 0xbb, 0xcc]);
        // EtherType (IPv4)
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn config_space_mac_and_status() {
        let mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x42];
        let (dev_fd, _host_fd) = make_socketpair();
        let dev = PciVirtioTap::from_fd(
            dev_fd,
            mac,
            DEFAULT_QUEUE_SIZE,
            test_logger(),
        );

        // Verify PCI identification via standard PCI config space.
        let mut id_regs = [0u8; 4];
        let mut ro = ReadOp::from_buf(0, &mut id_regs);
        PciEndpoint::cfg_rw(dev.as_ref(), RWOp::Read(&mut ro));
        assert_eq!(u16::from_le_bytes([id_regs[0], id_regs[1]]), VENDOR_VIRTIO);
        assert_eq!(u16::from_le_bytes([id_regs[2], id_regs[3]]), 0x1000);

        let mut class_regs = [0u8; 4];
        let mut ro = ReadOp::from_buf(8, &mut class_regs);
        PciEndpoint::cfg_rw(dev.as_ref(), RWOp::Read(&mut ro));
        assert_eq!(class_regs[2], 0x00); // subclass
        assert_eq!(class_regs[3], pci::bits::CLASS_NETWORK);

        // Verify device features.
        let feat = dev.features();
        assert_ne!(feat & VIRTIO_NET_F_MAC, 0);
        assert_ne!(feat & VIRTIO_NET_F_STATUS, 0);

        // Read full 8-byte device config space via `rw_dev_config`.
        let mut cfg = [0u8; VIRTIO_NET_CFG_SIZE];
        let mut ro = ReadOp::from_buf(0, &mut cfg);
        dev.rw_dev_config(RWOp::Read(&mut ro));
        assert_eq!(&cfg[0..6], &mac);
        assert_eq!(u16::from_le_bytes([cfg[6], cfg[7]]), VIRTIO_NET_S_LINK_UP);

        // Byte-by-byte MAC reads (as performed by Linux virtio-net) and 2-byte
        // status read via Modern BAR2 device config region (offset PAGE_SIZE).
        for (i, expected) in mac.iter().enumerate() {
            let mut b = [0u8; 1];
            let mut ro = ReadOp::from_buf(PAGE_SIZE + i, &mut b);
            dev.bar_rw(pci::BarN::BAR2, RWOp::Read(&mut ro));
            assert_eq!(b[0], *expected);
        }
        let mut status_bytes = [0u8; 2];
        let mut ro = ReadOp::from_buf(PAGE_SIZE + 6, &mut status_bytes);
        dev.bar_rw(pci::BarN::BAR2, RWOp::Read(&mut ro));
        assert_eq!(u16::from_le_bytes(status_bytes), VIRTIO_NET_S_LINK_UP);
    }

    #[test]
    fn tx_frame_legacy_and_modern() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut h = TapHarness::new(mac, 16);

        // Legacy mode (10-byte virtio-net header) with chained descriptors.
        let frame1 = sample_eth_frame(b"hello from guest tx legacy!");
        let hdr_legacy = [0u8; VIRTIO_NET_HDR_LEN_LEGACY];
        let d_hdr = h.tx_writer.add_readable(&h.mem_acc, &hdr_legacy);
        let d_body = h.tx_writer.add_readable(&h.mem_acc, &frame1);
        h.tx_writer.chain(&h.mem_acc, d_hdr, d_body);
        h.tx_writer.publish_avail(&h.mem_acc, d_hdr);

        let tx_vq = h.dev.virtio_state().queues.get(TX_QUEUE).unwrap();
        h.dev.queue_notify(tx_vq);

        let received1 = recv_dgram(&h.host_fd, 2048);
        assert_eq!(received1, frame1);
        assert_eq!(h.tx_writer.used_idx(&h.mem_acc), 1);
        let used0 = h.tx_writer.read_used_elem(&h.mem_acc, 0);
        assert_eq!(used0.id, u32::from(d_hdr));

        // Modern mode (12-byte virtio-net header with VIRTIO_F_VERSION_1).
        h.dev
            .set_features(
                VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_F_VERSION_1,
            )
            .unwrap();
        let frame2 = sample_eth_frame(b"hello from guest tx modern v1!");
        let mut single_buf = vec![0u8; VIRTIO_NET_HDR_LEN_V1];
        single_buf.extend_from_slice(&frame2);
        let d_single = h.tx_writer.add_readable(&h.mem_acc, &single_buf);
        h.tx_writer.publish_avail(&h.mem_acc, d_single);

        h.dev.queue_notify(tx_vq);

        let received2 = recv_dgram(&h.host_fd, 2048);
        assert_eq!(received2, frame2);
        assert_eq!(h.tx_writer.used_idx(&h.mem_acc), 2);
        let used1 = h.tx_writer.read_used_elem(&h.mem_acc, 1);
        assert_eq!(used1.id, u32::from(d_single));
    }

    #[test]
    fn rx_frame_legacy_modern_and_lifecycle() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let mut h = TapHarness::new(mac, 16);

        h.dev.start().expect("start virtio-tap");

        // Post a writable RX buffer and notify the RX queue.
        let d_rx = h.rx_writer.add_writable(&h.mem_acc, 2048);
        h.rx_writer.publish_avail(&h.mem_acc, d_rx);
        let rx_vq = h.dev.virtio_state().queues.get(RX_QUEUE).unwrap().clone();
        h.dev.queue_notify(&rx_vq);

        // Send a raw Ethernet frame from the host side.
        let frame1 = sample_eth_frame(b"hello from host rx legacy!");
        send_dgram(&h.host_fd, &frame1);

        h.wait_rx_used(1);
        let elem = h.rx_writer.read_used_elem(&h.mem_acc, 0);
        assert_eq!(elem.id, u32::from(d_rx));
        assert_eq!(elem.len as usize, VIRTIO_NET_HDR_LEN_LEGACY + frame1.len());

        let guest_data =
            h.rx_writer.read_desc_data(&h.mem_acc, d_rx, elem.len as usize);
        assert_eq!(&guest_data[..VIRTIO_NET_HDR_LEN_LEGACY], &[0u8; 10]);
        assert_eq!(&guest_data[VIRTIO_NET_HDR_LEN_LEGACY..], frame1.as_slice());

        // Reading BAR2 ISR status register (offset 3 * PAGE_SIZE) should show
        // queue interrupt bit (bit 0) was raised.
        let mut isr = [0u8; 1];
        let mut ro = ReadOp::from_buf(3 * PAGE_SIZE, &mut isr);
        h.dev.bar_rw(pci::BarN::BAR2, RWOp::Read(&mut ro));
        assert_eq!(isr[0] & 0x1, 0x1);

        // Pause, trigger a VirtIO reset via BAR2 DeviceStatus (offset 0x14),
        // negotiate VIRTIO_F_VERSION_1 (12-byte header), remap queues, and
        // resume.
        h.dev.pause();
        let ack = [VirtioStatus::ACK.bits()];
        let mut wo = WriteOp::from_buf(0x14, &ack);
        h.dev.bar_rw(pci::BarN::BAR2, RWOp::Write(&mut wo));
        let reset = [VirtioStatus::RESET.bits()];
        let mut wo = WriteOp::from_buf(0x14, &reset);
        h.dev.bar_rw(pci::BarN::BAR2, RWOp::Write(&mut wo));
        h.dev
            .set_features(
                VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_F_VERSION_1,
            )
            .unwrap();
        h.reset_writers();
        h.map_queues();
        h.dev.resume();

        let d_rx2 = h.rx_writer.add_writable(&h.mem_acc, 2048);
        h.rx_writer.publish_avail(&h.mem_acc, d_rx2);
        h.dev.queue_notify(&rx_vq);

        let frame2 = sample_eth_frame(b"hello from host rx modern v1!");
        send_dgram(&h.host_fd, &frame2);

        h.wait_rx_used(1);
        let elem2 = h.rx_writer.read_used_elem(&h.mem_acc, 0);
        assert_eq!(elem2.id, u32::from(d_rx2));
        assert_eq!(elem2.len as usize, VIRTIO_NET_HDR_LEN_V1 + frame2.len());

        let guest_data2 =
            h.rx_writer.read_desc_data(&h.mem_acc, d_rx2, elem2.len as usize);
        assert_eq!(&guest_data2[..VIRTIO_NET_HDR_LEN_V1], &[0u8; 12]);
        assert_eq!(&guest_data2[VIRTIO_NET_HDR_LEN_V1..], frame2.as_slice());

        h.dev.pause();
        h.dev.halt();
    }

    #[test]
    fn rx_frame_queued_until_buffer_posted() {
        let mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
        let mut h = TapHarness::new(mac, 16);

        h.dev.start().expect("start virtio-tap");

        // Send frame before guest posts any RX buffers.
        let frame = sample_eth_frame(b"queued before rx avail");
        send_dgram(&h.host_fd, &frame);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(h.rx_writer.used_idx(&h.mem_acc), 0);

        // Now post an RX buffer and kick the RX queue.
        let d_rx = h.rx_writer.add_writable(&h.mem_acc, 2048);
        h.rx_writer.publish_avail(&h.mem_acc, d_rx);
        let rx_vq = h.dev.virtio_state().queues.get(RX_QUEUE).unwrap();
        h.dev.queue_notify(rx_vq);

        h.wait_rx_used(1);
        let elem = h.rx_writer.read_used_elem(&h.mem_acc, 0);
        let guest_data =
            h.rx_writer.read_desc_data(&h.mem_acc, d_rx, elem.len as usize);
        assert_eq!(&guest_data[VIRTIO_NET_HDR_LEN_LEGACY..], frame.as_slice());

        h.dev.pause();
        h.dev.halt();
    }

    #[test]
    fn rx_mergeable_buffers_split_across_chains() {
        let mac = [0x02, 0xca, 0xfe, 0xba, 0xbe, 0x01];
        let mut h = TapHarness::new(mac, 16);

        h.dev
            .set_features(
                VIRTIO_NET_F_MAC
                    | VIRTIO_NET_F_STATUS
                    | VIRTIO_NET_F_MGR_RXBUF
                    | VIRTIO_F_EVENT_IDX
                    | VIRTIO_F_VERSION_1,
            )
            .unwrap();
        h.dev.start().expect("start virtio-tap");

        // Post three 256-byte RX buffers; send a 600-byte Ethernet frame
        // (total 612 bytes with 12-byte v1 header -> spans 3 chains).
        let d0 = h.rx_writer.add_writable(&h.mem_acc, 256);
        let d1 = h.rx_writer.add_writable(&h.mem_acc, 256);
        let d2 = h.rx_writer.add_writable(&h.mem_acc, 256);
        for d in [d0, d1, d2] {
            h.rx_writer.publish_avail(&h.mem_acc, d);
        }
        let rx_vq = h.dev.virtio_state().queues.get(RX_QUEUE).unwrap();
        h.dev.queue_notify(rx_vq);

        let payload: Vec<u8> = (0..586).map(|i| (i & 0xff) as u8).collect();
        let frame = sample_eth_frame(&payload);
        assert_eq!(frame.len(), 600);
        send_dgram(&h.host_fd, &frame);

        h.wait_rx_used(3);
        let e0 = h.rx_writer.read_used_elem(&h.mem_acc, 0);
        let e1 = h.rx_writer.read_used_elem(&h.mem_acc, 1);
        let e2 = h.rx_writer.read_used_elem(&h.mem_acc, 2);
        assert_eq!((e0.len, e1.len, e2.len), (256, 256, 100));

        let b0 = h.rx_writer.read_desc_data(&h.mem_acc, d0, e0.len as usize);
        let b1 = h.rx_writer.read_desc_data(&h.mem_acc, d1, e1.len as usize);
        let b2 = h.rx_writer.read_desc_data(&h.mem_acc, d2, e2.len as usize);

        // num_buffers at offset 10..12 must be 3.
        assert_eq!(u16::from_le_bytes([b0[10], b0[11]]), 3);

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&b0[VIRTIO_NET_HDR_LEN_V1..]);
        reassembled.extend_from_slice(&b1);
        reassembled.extend_from_slice(&b2);
        assert_eq!(reassembled, frame);

        h.dev.pause();
        h.dev.halt();
    }
}
