// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux TAP-backed VirtIO network device (`PciVirtioTap`).

use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

/// Maximum Ethernet frame size supported on RX/TX (covers jumbo/TSO-less
/// frames up to 64 KiB + Ethernet/VLAN headers).
const MAX_FRAME_SIZE: usize = 65568;

// Linux TUN/TAP ioctl and interface flags.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;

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
/// If `ifname` is empty, the kernel assigns the next available `tapN` name.
fn open_tap(ifname: &str) -> io::Result<(OwnedFd, String)> {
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
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;

    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            TUNSETIFF as libc::Ioctl,
            &mut ifr as *mut IfReq,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let nul_pos = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ifr.ifr_name.len());
    let assigned =
        String::from_utf8_lossy(&ifr.ifr_name[..nul_pos]).into_owned();
    Ok((fd, assigned))
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        let rc = unsafe {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)
        };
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
    if (feat & VIRTIO_F_VERSION_1) != 0
        || (feat & VIRTIO_NET_F_MGR_RXBUF) != 0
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
    rx_vq: Arc<VirtQueue>,
    acc_mem: MemAccessor,
    hdr_len: AtomicUsize,
    rx_quiesced: AtomicBool,
    rx_lock: Mutex<()>,
    control: Mutex<WorkerControl>,
    cv: Condvar,
    log: Logger,
}

impl TapShared {
    fn is_target_running(&self) -> bool {
        self.control.lock().unwrap().target == WorkerTarget::Running
    }

    fn wake(&self) {
        signal_eventfd(self.wake_fd.as_raw_fd());
    }

    fn rx_vq_usable(&self, mem: &MemCtx) -> bool {
        self.rx_vq.is_mapped()
            && (self.rx_vq.is_enabled() || self.rx_vq.is_alive())
            && !self.rx_vq.avail_is_empty(mem)
    }

    fn rx_queue_ready(&self) -> bool {
        let _guard = self.rx_lock.lock().unwrap();
        if self.rx_quiesced.load(Ordering::Acquire) {
            return false;
        }
        let Some(mem) = self.acc_mem.access() else {
            return false;
        };
        self.rx_vq_usable(&mem)
    }

    fn drain_rx(&self, rx_buf: &mut [u8]) -> DrainResult {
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
            if !self.rx_vq_usable(&mem) {
                return DrainResult::NoRxBuffers;
            }

            let hdr_len = self.hdr_len.load(Ordering::Acquire);
            let rc = unsafe {
                libc::read(
                    self.tap_fd.as_raw_fd(),
                    rx_buf[hdr_len..].as_mut_ptr().cast::<libc::c_void>(),
                    MAX_FRAME_SIZE,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                match err.kind() {
                    ErrorKind::Interrupted => continue,
                    ErrorKind::WouldBlock => return DrainResult::WouldBlock,
                    _ => {
                        warn!(
                            self.log,
                            "virtio-tap: RX read failed";
                            "err" => %err,
                        );
                        return DrainResult::WouldBlock;
                    }
                }
            }
            let n = rc as usize;
            if n == 0 {
                return DrainResult::Eof;
            }

            if self.rx_vq.pop_avail(&mut chain, &mem).is_none() {
                return DrainResult::NoRxBuffers;
            }

            let total_len = hdr_len + n;
            if chain.remain_write_bytes() >= total_len {
                rx_buf[..hdr_len].fill(0);
                let written =
                    write_chain_bytes(&mut chain, &mem, &rx_buf[..total_len]);
                if written != total_len {
                    warn!(
                        self.log,
                        "virtio-tap: short RX chain write";
                        "expected" => total_len,
                        "written" => written,
                    );
                }
            } else {
                warn!(
                    self.log,
                    "virtio-tap: RX chain too small for frame";
                    "avail" => chain.remain_write_bytes(),
                    "needed" => total_len,
                );
            }
            self.rx_vq.push_used(&mut chain, &mem);
        }
    }
}

fn rx_worker_loop(shared: Arc<TapShared>) {
    let mut rx_buf = vec![0u8; VIRTIO_NET_HDR_LEN_V1 + MAX_FRAME_SIZE];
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
            match shared.drain_rx(&mut rx_buf) {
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

/// VirtIO-Net PCI device backed by a Linux TAP interface.
pub struct PciVirtioTap {
    virtio_state: PciVirtioState,
    pci_state: pci::DeviceState,
    mac: [u8; 6],
    ifname: Option<String>,
    shared: Arc<TapShared>,
    tx_buf: Mutex<Vec<u8>>,
    rx_thread: Mutex<Option<JoinHandle<()>>>,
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
        let (tap_fd, assigned) = open_tap(ifname)?;
        Ok(Self::from_fd_inner(tap_fd, Some(assigned), mac, qsz, log))
    }

    /// Construct a `PciVirtioTap` from an already-open TAP (or datagram
    /// socket) file descriptor.
    pub fn from_fd(
        tap_fd: OwnedFd,
        mac: [u8; 6],
        queue_size: u16,
        log: Logger,
    ) -> Arc<Self> {
        let qsz = VqSize::new(queue_size);
        Self::from_fd_inner(tap_fd, None, mac, qsz, log)
    }

    fn from_fd_inner(
        tap_fd: OwnedFd,
        ifname: Option<String>,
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

        let wake_fd = create_eventfd().expect("create virtio-tap eventfd");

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
        let acc_mem =
            pci_state.acc_mem.child(Some("virtio-tap-rx".to_string()));

        let shared = Arc::new(TapShared {
            tap_fd,
            wake_fd,
            rx_vq,
            acc_mem,
            hdr_len: AtomicUsize::new(VIRTIO_NET_HDR_LEN_LEGACY),
            rx_quiesced: AtomicBool::new(false),
            rx_lock: Mutex::new(()),
            control: Mutex::new(WorkerControl {
                target: WorkerTarget::Paused,
                running: false,
            }),
            cv: Condvar::new(),
            log,
        });

        Arc::new(Self {
            virtio_state,
            pci_state,
            mac,
            ifname,
            shared,
            tx_buf: Mutex::new(Vec::new()),
            rx_thread: Mutex::new(None),
        })
    }

    /// Returns the kernel TAP interface name if opened via [`Self::new`].
    pub fn ifname(&self) -> Option<&str> {
        self.ifname.as_deref()
    }

    /// Returns the configured MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn update_hdr_len(&self, feat: u64) {
        self.shared
            .hdr_len
            .store(header_len_for_features(feat), Ordering::Release);
    }

    fn net_cfg_read(&self, id: &NetReg, ro: &mut ReadOp) {
        match id {
            NetReg::Mac => ro.write_bytes(&self.mac),
            NetReg::Status => ro.write_u16(VIRTIO_NET_S_LINK_UP),
        }
    }

    fn process_tx(&self, vq: &VirtQueue) {
        let Some(mem) = self.pci_state.acc_mem.access() else {
            return;
        };

        let mut tx_buf = self.tx_buf.lock().unwrap();
        let hdr_len = self.shared.hdr_len.load(Ordering::Acquire);
        let mut chain = Chain::with_capacity(16);

        while vq.pop_avail(&mut chain, &mem).is_some() {
            let total_len = chain.remain_read_bytes();
            if total_len > hdr_len {
                let frame_len = total_len - hdr_len;
                if frame_len <= MAX_FRAME_SIZE {
                    tx_buf.resize(total_len, 0);
                    let read = read_chain_bytes(&mut chain, &mem, &mut tx_buf);
                    if read == total_len {
                        self.write_tap_frame(&tx_buf[hdr_len..total_len]);
                    } else {
                        warn!(
                            self.shared.log,
                            "virtio-tap: short TX chain read";
                            "expected" => total_len,
                            "read" => read,
                        );
                    }
                } else {
                    warn!(
                        self.shared.log,
                        "virtio-tap: dropping oversized TX frame";
                        "len" => frame_len,
                    );
                }
            } else {
                warn!(
                    self.shared.log,
                    "virtio-tap: dropping undersized TX frame";
                    "len" => total_len,
                    "hdr_len" => hdr_len,
                );
            }

            vq.push_used(&mut chain, &mem);
        }
    }

    fn write_tap_frame(&self, frame: &[u8]) {
        let fd = self.shared.tap_fd.as_raw_fd();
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
                        self.shared.log,
                        "virtio-tap: TX EAGAIN, dropping frame";
                        "len" => frame.len(),
                    );
                    break;
                }
                _ => {
                    warn!(
                        self.shared.log,
                        "virtio-tap: TX write failed";
                        "err" => %err,
                        "len" => frame.len(),
                    );
                    break;
                }
            }
        }
    }

    fn start_rx_worker(&self) -> io::Result<()> {
        let mut thread_slot = self.rx_thread.lock().unwrap();
        if thread_slot.is_none() {
            let shared = self.shared.clone();
            let handle = thread::Builder::new()
                .name("virtio-tap-rx".to_string())
                .spawn(move || rx_worker_loop(shared))?;
            *thread_slot = Some(handle);
        }
        drop(thread_slot);

        let mut ctrl = self.shared.control.lock().unwrap();
        if ctrl.target == WorkerTarget::Exit {
            return Ok(());
        }
        ctrl.target = WorkerTarget::Running;
        self.shared.cv.notify_all();
        self.shared.wake();
        let _ctrl = self.shared.cv.wait_while(ctrl, |c| {
            !c.running && c.target == WorkerTarget::Running
        });
        Ok(())
    }

    fn pause_rx_worker(&self) {
        let mut ctrl = self.shared.control.lock().unwrap();
        if ctrl.target == WorkerTarget::Exit {
            return;
        }
        ctrl.target = WorkerTarget::Paused;
        self.shared.wake();
        self.shared.cv.notify_all();
        let _ctrl = self.shared.cv.wait_while(ctrl, |c| c.running);
    }

    fn stop_rx_worker(&self) {
        {
            let mut ctrl = self.shared.control.lock().unwrap();
            ctrl.target = WorkerTarget::Exit;
            self.shared.wake();
            self.shared.cv.notify_all();
        }
        let handle = self.rx_thread.lock().unwrap().take();
        if let Some(handle) = handle {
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
        VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS
    }

    fn set_features(&self, feat: u64) -> Result<(), ()> {
        self.update_hdr_len(feat);
        Ok(())
    }

    fn queue_notify(&self, vq: &VirtQueue) {
        match vq.id {
            RX_QUEUE => {
                self.shared.rx_quiesced.store(false, Ordering::Release);
                self.shared.wake();
            }
            TX_QUEUE => {
                self.process_tx(vq);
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
                self.shared.wake();
            }
            (RX_QUEUE, VqChange::Address) => {
                self.shared.rx_quiesced.store(false, Ordering::Release);
                self.shared.wake();
            }
            (TX_QUEUE, VqChange::Reset) => {
                let _guard = self.tx_buf.lock().unwrap();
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
        self.shared
            .hdr_len
            .store(VIRTIO_NET_HDR_LEN_LEGACY, Ordering::Release);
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
        self.update_hdr_len(feat);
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
            let dev =
                PciVirtioTap::from_fd(dev_fd, mac, qsize, test_logger());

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
        assert_eq!(
            u16::from_le_bytes([cfg[6], cfg[7]]),
            VIRTIO_NET_S_LINK_UP
        );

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
        assert_eq!(
            elem.len as usize,
            VIRTIO_NET_HDR_LEN_LEGACY + frame1.len()
        );

        let guest_data = h.rx_writer.read_desc_data(
            &h.mem_acc,
            d_rx,
            elem.len as usize,
        );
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

        let guest_data2 = h.rx_writer.read_desc_data(
            &h.mem_acc,
            d_rx2,
            elem2.len as usize,
        );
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
        let guest_data = h.rx_writer.read_desc_data(
            &h.mem_acc,
            d_rx,
            elem.len as usize,
        );
        assert_eq!(&guest_data[VIRTIO_NET_HDR_LEN_LEGACY..], frame.as_slice());

        h.dev.pause();
        h.dev.halt();
    }
}
