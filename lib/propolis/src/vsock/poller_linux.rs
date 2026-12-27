// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::Condvar;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use iddqd::IdHashMap;
use nix::poll::PollFlags;
use slog::{error, info, warn, Logger};

use crate::hw::virtio::vsock::VsockVq;
use crate::hw::virtio::vsock::VSOCK_RX_QUEUE;
use crate::hw::virtio::vsock::VSOCK_TX_QUEUE;
use crate::vsock::packet::VsockPacket;
use crate::vsock::packet::VsockPacketFlags;
use crate::vsock::packet::VsockSocketType;
use crate::vsock::probes;
use crate::vsock::proxy::ConnKey;
use crate::vsock::proxy::VsockPortMapping;
use crate::vsock::proxy::VsockProxyConn;
use crate::vsock::GuestCid;
use crate::vsock::VSOCK_HOST_CID;

use super::packet::VsockGuestAddr;
use super::packet::VsockPacketOp;

bitflags! {
    pub struct PollEvents: i32 {
        const IN = libc::POLLIN as i32;
        const OUT = libc::POLLOUT as i32;
    }
}

/// How long we will wait to receive a RST from a guest when closing a
/// connection, and how long we will wait when a guest closes its connection
/// for the host to drain its vbuf to the underlying socket.
const DEFAULT_QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);

/// Reserved epoll user-data token for the wakeup `eventfd`.
const WAKEUP_TOKEN: u64 = 0;

/// Pending user-event bitmask flags paired with the wakeup `eventfd`.
const EVENT_TX_QUEUE: u8 = 1 << 0;
const EVENT_RX_QUEUE: u8 = 1 << 1;
const EVENT_PAUSE: u8 = 1 << 2;

struct Wakeup {
    event_fd: OwnedFd,
    pending: AtomicU8,
}

impl Wakeup {
    fn new() -> std::io::Result<Self> {
        let fd = unsafe {
            libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            event_fd: unsafe { OwnedFd::from_raw_fd(fd) },
            pending: AtomicU8::new(0),
        })
    }

    fn as_raw_fd(&self) -> RawFd {
        self.event_fd.as_raw_fd()
    }

    fn notify(&self, event_bit: u8) -> std::io::Result<()> {
        self.pending.fetch_or(event_bit, Ordering::Release);
        let val: u64 = 1;
        loop {
            let ret = unsafe {
                libc::write(
                    self.event_fd.as_raw_fd(),
                    (&val as *const u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if ret >= 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                // Counter is saturated (u64::MAX - 1); the eventfd is already
                // readable so epoll_wait will wake up.
                Some(libc::EAGAIN) => return Ok(()),
                _ => return Err(err),
            }
        }
    }

    fn drain_and_take(&self) -> u8 {
        let mut buf: u64 = 0;
        loop {
            let ret = unsafe {
                libc::read(
                    self.event_fd.as_raw_fd(),
                    (&mut buf as *mut u64).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if ret >= 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                _ => break,
            }
        }
        // Swap *after* draining eventfd so no concurrent notify() can lose its
        // wakeup.
        self.pending.swap(0, Ordering::AcqRel)
    }
}

struct PollerState {
    cv: Condvar,
    running: Mutex<bool>,
}

impl PollerState {
    fn new() -> Self {
        Self { cv: Condvar::new(), running: Mutex::new(false) }
    }

    fn wait_stopped(&self) {
        let guard = self.running.lock().unwrap();
        let _res = self.cv.wait_while(guard, |g| *g).unwrap();
    }

    fn set_stopped(&self) {
        let mut guard = self.running.lock().unwrap();
        if *guard {
            *guard = false;
            self.cv.notify_all();
        }
    }

    fn set_running(&self) {
        let mut guard = self.running.lock().unwrap();
        *guard = true;
    }
}

/// Commands that can be sent to a paused `poller_loop`.
enum PausedCmd {
    /// Continue execution
    Resume,
    /// Cleanup all connection state and queued packets
    Reset { oneshot: mpsc::SyncSender<()> },
    /// Shutdown the event-loop
    Halt,
}

pub struct VsockPollerNotify {
    wakeup: Arc<Wakeup>,
    state: Arc<PollerState>,
    pause_tx: mpsc::SyncSender<PausedCmd>,
}

impl VsockPollerNotify {
    pub fn queue_notify(&self, id: u16) -> std::io::Result<()> {
        match id {
            VSOCK_RX_QUEUE => self.wakeup.notify(EVENT_RX_QUEUE),
            VSOCK_TX_QUEUE => self.wakeup.notify(EVENT_TX_QUEUE),
            _ => Ok(()),
        }
    }

    pub fn pause(&self) -> std::io::Result<()> {
        self.wakeup.notify(EVENT_PAUSE)
    }

    pub fn resume(&self) {
        self.pause_tx.send(PausedCmd::Resume).unwrap();
    }

    pub fn reset(&self) {
        let (tx, rx) = mpsc::sync_channel(0);
        self.pause_tx.send(PausedCmd::Reset { oneshot: tx }).unwrap();
        rx.recv().unwrap();
    }

    pub fn halt(&self) {
        self.pause_tx.send(PausedCmd::Halt).unwrap();
    }

    pub fn wait_stopped(&self) {
        self.state.wait_stopped();
    }
}

/// Set of epoll flags that signifies a readable event.
const fn is_readable(events: u32) -> bool {
    const READABLE: u32 = (libc::EPOLLIN
        | libc::EPOLLHUP
        | libc::EPOLLERR
        | libc::EPOLLPRI
        | libc::EPOLLRDHUP) as u32;
    (events & READABLE) != 0
}

/// Set of epoll flags that signifies a writable event.
const fn is_writable(events: u32) -> bool {
    const WRITABLE: u32 =
        (libc::EPOLLOUT | libc::EPOLLHUP | libc::EPOLLERR) as u32;
    (events & WRITABLE) != 0
}

/// Convert `PollFlags` interests into Linux epoll event flags.
fn poll_flags_to_epoll(flags: PollFlags) -> u32 {
    let mut events: u32 = 0;
    if flags.contains(PollFlags::POLLIN) {
        events |= libc::EPOLLIN as u32;
    }
    if flags.contains(PollFlags::POLLOUT) {
        events |= libc::EPOLLOUT as u32;
    }
    events
}

#[derive(Debug)]
enum RxEvent {
    /// Vsock RST packet
    Reset(ConnKey),
    /// Vsock RESPONSE packet
    NewConnection(ConnKey),
    /// Vsock CREDIT_UPDATE packet
    CreditUpdate(ConnKey),
}

struct ClosingConn {
    key: ConnKey,
    started: Instant,
}

struct EpollEntry {
    token: u64,
    fd: RawFd,
    host_eof: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadOutcome {
    Continue,
    RxBlocked,
    NoCredit,
    Eof,
    Removed,
}

pub struct VsockPoller {
    log: Logger,
    start_barrier: Arc<Barrier>,
    /// The guest context id
    guest_cid: GuestCid,
    /// Port mappings we are proxying packets to and from
    port_mappings: IdHashMap<VsockPortMapping>,
    /// The Linux epoll instance fd
    epoll_fd: OwnedFd,
    /// Shared wakeup eventfd + pending user-event bitmask
    wakeup: Arc<Wakeup>,
    /// Monotonic token allocator for epoll user data (`0` is reserved for
    /// `WAKEUP_TOKEN`)
    next_token: u64,
    /// Map from epoll token to connection key
    token_to_key: HashMap<u64, ConnKey>,
    /// Map from connection key to its epoll registration state
    key_to_entry: HashMap<ConnKey, EpollEntry>,
    /// The virtqueues associated with the vsock device
    queues: VsockVq,
    /// Handle used to manage the [`Lifecycle`] of the event-loop
    state: Arc<PollerState>,
    pause_rx: mpsc::Receiver<PausedCmd>,
    pause_tx: mpsc::SyncSender<PausedCmd>,
    /// The connection map of guest connected streams
    connections: HashMap<ConnKey, VsockProxyConn>,
    /// Queue of vsock packets that need to be sent to the guest
    rx: VecDeque<RxEvent>,
    /// Connections blocked waiting for rx queue descriptors
    rx_blocked: Vec<ConnKey>,
    /// Connections waiting to be reaped
    quiescing: VecDeque<ClosingConn>,
}

impl VsockPoller {
    /// Create a new `VsockPoller`.
    ///
    /// This poller is responsible for driving virtio-socket connections between
    /// the guest VM and host sockets.
    pub fn new(
        log: Logger,
        start_barrier: Arc<Barrier>,
        cid: GuestCid,
        queues: VsockVq,
        port_mappings: IdHashMap<VsockPortMapping>,
    ) -> std::io::Result<Self> {
        let epoll_fd = unsafe {
            let fd = libc::epoll_create1(libc::EPOLL_CLOEXEC);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };

        let wakeup = Arc::new(Wakeup::new()?);

        // Register the wakeup eventfd persistently (level-triggered).
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: WAKEUP_TOKEN,
        };
        let ret = unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                wakeup.as_raw_fd(),
                &mut ev,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let (pause_tx, pause_rx) = mpsc::sync_channel(1);

        info!(
            &log,
            "vsock poller configured with";
            "mappings" => ?port_mappings,
        );

        Ok(Self {
            log,
            start_barrier,
            guest_cid: cid,
            port_mappings,
            epoll_fd,
            wakeup,
            next_token: 1,
            token_to_key: Default::default(),
            key_to_entry: Default::default(),
            queues,
            state: Arc::new(PollerState::new()),
            pause_rx,
            pause_tx,
            connections: Default::default(),
            rx: Default::default(),
            rx_blocked: Default::default(),
            quiescing: Default::default(),
        })
    }

    /// Get a handle to a `VsockPollerNotify`.
    pub fn notify_handle(&self) -> VsockPollerNotify {
        VsockPollerNotify {
            wakeup: Arc::clone(&self.wakeup),
            state: Arc::clone(&self.state),
            pause_tx: self.pause_tx.clone(),
        }
    }

    /// Start the event loop.
    pub fn run(mut self) -> JoinHandle<()> {
        std::thread::Builder::new()
            .name("vsock-event-loop".to_string())
            .spawn(move || self.poller_loop())
            .expect("failed to spawn vsock event loop")
    }

    /// Allocate a unique non-zero epoll token.
    fn alloc_token(&mut self) -> u64 {
        loop {
            let token = self.next_token;
            self.next_token = self.next_token.wrapping_add(1);
            if token != WAKEUP_TOKEN && !self.token_to_key.contains_key(&token)
            {
                return token;
            }
        }
    }

    /// Remove a connection from tracking and deregister its fd from epoll.
    fn remove_conn(&mut self, key: ConnKey) -> Option<VsockProxyConn> {
        if let Some(entry) = self.key_to_entry.remove(&key) {
            self.token_to_key.remove(&entry.token);
            unsafe {
                libc::epoll_ctl(
                    self.epoll_fd.as_raw_fd(),
                    libc::EPOLL_CTL_DEL,
                    entry.fd,
                    std::ptr::null_mut(),
                );
            }
        }
        self.connections.remove(&key)
    }

    /// Handle the guest's VIRTIO_VSOCK_OP_REQUEST packet.
    fn handle_connection_request(&mut self, key: ConnKey, packet: VsockPacket) {
        if self.connections.contains_key(&key) {
            // Connection already exists
            self.send_conn_rst(key);
            return;
        }

        let Some(mapping) = self.port_mappings.get(&packet.header.dst_port())
        else {
            // Drop the unknown connection so that it times out in the guest.
            warn!(
                &self.log,
                "dropping connect request to unknown mapping";
                "packet" => ?packet,
            );
            return;
        };

        match VsockProxyConn::new(mapping.addr()) {
            Ok(mut conn) => {
                conn.update_peer_credit(&packet.header);
                self.connections.insert(key, conn);
                self.rx.push_back(RxEvent::NewConnection(key));
            }
            Err(e) => {
                self.send_conn_rst(key);
                error!(self.log, "{e}");
            }
        };
    }

    /// Handle the guest's VIRTIO_VSOCK_OP_SHUTDOWN packet.
    fn handle_shutdown(&mut self, key: ConnKey, flags: VsockPacketFlags) {
        let mut remove_and_rst = false;
        let mut start_quiesce = false;

        if let Entry::Occupied(mut entry) = self.connections.entry(key) {
            let conn = entry.get_mut();

            // Guest won't receive more data
            if flags.contains(VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_RECEIVE)
            {
                if let Err(e) = conn.shutdown_guest_read() {
                    error!(
                        &self.log,
                        "cannot transition vsock connection state: {e}";
                        "conn" => ?conn,
                    );
                    remove_and_rst = true;
                }
            }

            // Guest won't send more data
            if !remove_and_rst
                && flags
                    .contains(VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_SEND)
            {
                if let Err(e) = conn.shutdown_guest_write() {
                    error!(
                        &self.log,
                        "cannot transition vsock connection state: {e}";
                        "conn" => ?conn,
                    );
                    remove_and_rst = true;
                }
            }

            if !remove_and_rst && conn.should_close() {
                if !conn.has_buffered_data() {
                    remove_and_rst = true;
                } else {
                    start_quiesce = true;
                }
            }
        }

        if remove_and_rst {
            self.remove_conn(key);
            // virtio spec states:
            //
            // Clean disconnect is achieved by one or more
            // VIRTIO_VSOCK_OP_SHUTDOWN packets that indicate no more data will
            // be sent and received, followed by a VIRTIO_VSOCK_OP_RST response
            // from the peer.
            self.send_conn_rst(key);
        } else if start_quiesce {
            self.quiescing.push_back(ClosingConn {
                key,
                started: Instant::now(),
            });
        }
    }

    /// Handle the guest's VIRTIO_VSOCK_OP_RW packet.
    fn handle_rw_packet(&mut self, key: ConnKey, packet: VsockPacket) {
        let mut remove_and_rst = false;
        let mut to_associate = None;

        if let Some(conn) = self.connections.get_mut(&key) {
            // If we have a valid connection, attempt to consume the guest's
            // packet.
            if let Err(e) = conn.recv_packet(packet) {
                error!(
                    &self.log,
                    "failed to push vsock packet data into the conn vbuf: {e}";
                    "conn" => ?conn,
                );
                remove_and_rst = true;
            } else if let Some(interests) = conn.poll_interests() {
                to_associate = Some((conn.get_fd(), interests));
            }
        }

        if remove_and_rst {
            self.remove_conn(key);
            self.send_conn_rst(key);
        } else if let Some((fd, interests)) = to_associate {
            self.associate_fd(key, fd, interests);
        }
    }

    /// Handle the guest's tx virtqueue.
    fn handle_tx_queue_event(&mut self) {
        loop {
            let packet = match self.queues.recv_packet().transpose() {
                Ok(Some(packet)) => packet,
                // No more packets on the guest's tx queue
                Ok(None) => break,
                Err(e) => {
                    warn!(&self.log, "dropping invalid vsock packet: {e}");
                    continue;
                }
            };

            probes::vsock_pkt_tx!(|| &packet.header);
            // If the packet is not destined for the host drop it.
            if packet.header.dst_cid() != VSOCK_HOST_CID {
                warn!(
                    &self.log,
                    "dropping vsock packet not destined for the host";
                    "packet" => ?packet,
                );
                continue;
            }

            // If the packet is not coming from our guest drop it.
            if packet.header.src_cid() != self.guest_cid.get() {
                // Note that we could send a RST here but technically we should
                // not know how to address this guest cid as it's not the one
                // we assigned to our guest.
                warn!(
                    &self.log,
                    "dropping vsock packet not arriving from our guest cid";
                    "packet" => ?packet,
                );
                continue;
            }

            let key = ConnKey {
                host_port: packet.header.dst_port(),
                guest_port: packet.header.src_port(),
            };

            // We only support stream connections
            let Some(VsockSocketType::Stream) = packet.header.socket_type()
            else {
                self.send_conn_rst(key);
                warn!(
                    &self.log,
                    "received invalid vsock packet type";
                    "packet" => ?packet,
                );
                continue;
            };

            let Some(packet_op) = packet.header.op() else {
                warn!(
                    &self.log,
                    "received vsock packet with unknown op code";
                    "packet" => ?packet,
                );
                return;
            };

            if let Some(conn) = self.connections.get_mut(&key) {
                // Regardless of the vsock operation, we need to record the
                // peer's credit info.
                let old_credit = conn.peer_credit();
                conn.update_peer_credit(&packet.header);
                let credit_restored =
                    old_credit == 0 && conn.peer_credit() > 0;

                match packet_op {
                    VsockPacketOp::Reset => {
                        self.remove_conn(key);
                    }
                    VsockPacketOp::Shutdown => {
                        self.handle_shutdown(key, packet.header.flags());
                    }
                    VsockPacketOp::CreditUpdate => {}
                    VsockPacketOp::CreditRequest => {
                        self.rx.push_back(RxEvent::CreditUpdate(key));
                    }
                    VsockPacketOp::ReadWrite => {
                        self.handle_rw_packet(key, packet);
                    }
                    // We are operating on an existing connection; either of
                    // these should not be received.
                    op @ (VsockPacketOp::Request | VsockPacketOp::Response) => {
                        warn!(
                            &self.log,
                            "received vsock packet with op code \
                            {op:?} while operating on an existing connection"
                        );
                    }
                }

                if credit_restored
                    && !matches!(
                        packet_op,
                        VsockPacketOp::Reset | VsockPacketOp::ReadWrite
                    )
                {
                    if let Some(conn) = self.connections.get(&key) {
                        if let Some(interests) = conn.poll_interests() {
                            let fd = conn.get_fd();
                            self.associate_fd(key, fd, interests);
                        }
                    }
                }
            } else {
                match packet_op {
                    VsockPacketOp::Request => {
                        self.handle_connection_request(key, packet)
                    }
                    VsockPacketOp::Reset => {}
                    _ => {
                        warn!(
                            &self.log,
                            "received a vsock packet for an unknown connection \
                            that was not a REQUEST or RST";
                            "packet" => ?packet,
                        );
                    }
                }
            }
        }
    }

    /// Process the rx virtqueue (host -> guest).
    fn handle_rx_queue_event(&mut self) {
        // Now that more descriptors have become available for sending vsock
        // packets attempt to drain pending packets.
        self.process_pending_rx();

        // Re-register connections that were blocked waiting for rx queue space.
        for key in std::mem::take(&mut self.rx_blocked).drain(..) {
            // It's possible that the guest has sent a RST for this connection
            // while we were blocked and we removed our tracked `ConnKey`.
            if let Some(conn) = self.connections.get(&key) {
                // It's possible that by the time we are ready to send the guest
                // data again it has since sent us a SHUTDOWN with the
                // `VIRTIO_VSOCK_SHUTDOWN_F_RECEIVE` flag and the connection is
                // in the process of shutting down.
                if let Some(interests) = conn.poll_interests() {
                    let fd = conn.get_fd();
                    self.associate_fd(key, fd, interests);
                }
            }
        }
    }

    /// Attempt to send any queued rx packets destined for the guest.
    fn process_pending_rx(&mut self) {
        while !self.rx.is_empty() {
            // Skip stale CreditUpdate events for closed connections before
            // taking an rx permit.
            if let Some(RxEvent::CreditUpdate(key)) = self.rx.front() {
                if !self.connections.contains_key(key) {
                    self.rx.pop_front();
                    continue;
                }
            }

            let Some(permit) = self.queues.try_rx_permit() else {
                break;
            };
            let rx_event = self.rx.pop_front().expect("checked non-empty");

            match rx_event {
                RxEvent::Reset(key) => {
                    let packet = VsockPacket::new_reset(
                        VsockGuestAddr::from_conn_key(self.guest_cid, key),
                    );
                    permit.write(&packet.header, &packet.data);
                }
                RxEvent::NewConnection(key) => {
                    let packet = VsockPacket::new_response(
                        VsockGuestAddr::from_conn_key(self.guest_cid, key),
                    );
                    permit.write(&packet.header, &packet.data);

                    let mut remove_and_rst = false;
                    let mut to_associate = None;

                    if let Some(conn) = self.connections.get_mut(&key) {
                        if let Err(e) = conn.set_established() {
                            error!(
                                &self.log,
                                "cannot transition vsock connection state: {e}";
                                "conn" => ?conn,
                            );
                            remove_and_rst = true;
                        } else if let Some(interests) = conn.poll_interests() {
                            to_associate = Some((conn.get_fd(), interests));
                        }
                    }

                    if remove_and_rst {
                        self.remove_conn(key);
                        self.send_conn_rst(key);
                    } else if let Some((fd, interests)) = to_associate {
                        self.associate_fd(key, fd, interests);
                    }
                }
                RxEvent::CreditUpdate(key) => {
                    if let Some(conn) = self.connections.get_mut(&key) {
                        let packet = VsockPacket::new_credit_update(
                            VsockGuestAddr::from_conn_key(self.guest_cid, key),
                            conn.fwd_cnt(),
                        );
                        permit.write(&packet.header, &packet.data);
                        conn.mark_credit_sent();
                    }
                }
            }
        }
    }

    /// Drain the wakeup eventfd and handle any pending user events.
    /// Returns `true` if the event loop should pause.
    fn handle_wakeup_event(&mut self) -> bool {
        let bits = self.wakeup.drain_and_take();
        if bits & EVENT_TX_QUEUE != 0 {
            self.handle_tx_queue_event();
        }
        if bits & EVENT_RX_QUEUE != 0 {
            self.handle_rx_queue_event();
        }
        (bits & EVENT_PAUSE) != 0
    }

    /// Handle an fd event by flushing data to the underlying socket from the
    /// connection's [`VsockBuf`], and by reading data from the socket and
    /// sending it to the guest as a `VIRTIO_VSOCK_OP_RW` packet.
    fn handle_fd_event(
        &mut self,
        key: ConnKey,
        events: u32,
        read_buf: &mut [u8],
    ) {
        if is_writable(events) {
            self.handle_writable_fd(key);
        }

        let read_outcome = if is_readable(events) {
            self.handle_readable_fd(key, read_buf)
        } else {
            ReadOutcome::Continue
        };

        let Some(conn) = self.connections.get(&key) else {
            return;
        };

        let Some(mut interests) = conn.poll_interests() else {
            return;
        };

        if matches!(
            read_outcome,
            ReadOutcome::RxBlocked | ReadOutcome::NoCredit | ReadOutcome::Eof
        ) {
            interests.remove(PollFlags::POLLIN);
        }

        if !interests.is_empty() {
            let fd = conn.get_fd();
            self.associate_fd(key, fd, interests);
        }
    }

    /// When an fd is writable, drain buffered guest data to the host socket.
    fn handle_writable_fd(&mut self, key: ConnKey) {
        let mut close_now = false;
        {
            let Some(conn) = self.connections.get_mut(&key) else {
                return;
            };

            loop {
                match conn.flush() {
                    Ok(0) => break,
                    Ok(nbytes) => {
                        conn.update_fwd_cnt(nbytes as u32);
                        if conn.needs_credit_update() {
                            self.rx.push_back(RxEvent::CreditUpdate(key));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => {
                        error!(&self.log, "error writing to socket: {e}");
                        break;
                    }
                }
            }

            // We have finished draining our buffered data to the host, so check
            // if we should remove ourselves from the active connections.
            if conn.should_close() && !conn.has_buffered_data() {
                close_now = true;
            }
        }

        if close_now {
            self.remove_conn(key);
            self.send_conn_rst(key);
        }
    }

    /// When an fd is readable, read from host socket and send to guest.
    fn handle_readable_fd(
        &mut self,
        key: ConnKey,
        read_buf: &mut [u8],
    ) -> ReadOutcome {
        let mut remove_on_err = false;
        let outcome = {
            let VsockPoller {
                log,
                queues,
                connections,
                guest_cid,
                rx_blocked,
                quiescing,
                ..
            } = self;

            let Some(conn) = connections.get_mut(&key) else {
                return ReadOutcome::Removed;
            };

            // The guest is no longer expecting any data
            if !conn.guest_can_read() {
                return ReadOutcome::Continue;
            }

            loop {
                let credit = conn.peer_credit();
                if credit == 0 {
                    break ReadOutcome::NoCredit;
                }

                let Some(permit) = queues.try_rx_permit() else {
                    rx_blocked.push(key);
                    break ReadOutcome::RxBlocked;
                };

                let max_read = read_buf
                    .len()
                    // limited by how many bytes the desc chain has
                    .min(permit.available_data_space())
                    // limited by how many bytes the guest can handle
                    .min(credit as usize);

                match conn.socket.read(&mut read_buf[..max_read]) {
                    Ok(0) => {
                        // TODO (propolis#1102):
                        // This is an overly aggressive shutdown. Typically EOF
                        // signals that the connection has been closed, however
                        // one can intentionally shutdown read|write halves
                        // independently.
                        type Flags = VsockPacketFlags;
                        let flags = Flags::VIRTIO_VSOCK_SHUTDOWN_F_SEND
                            | Flags::VIRTIO_VSOCK_SHUTDOWN_F_RECEIVE;
                        let packet = VsockPacket::new_shutdown(
                            VsockGuestAddr::from_conn_key(*guest_cid, key),
                            flags,
                            conn.fwd_cnt(),
                        );
                        permit.write(&packet.header, &packet.data);
                        quiescing.push_back(ClosingConn {
                            key,
                            started: Instant::now(),
                        });
                        break ReadOutcome::Eof;
                    }
                    Ok(nbytes) => {
                        let read_u32: u32 = nbytes
                            .try_into()
                            .expect("max_read is <=u32::MAX by min() above");
                        conn.update_tx_cnt(read_u32);
                        let VsockPacket { header, data } = VsockPacket::new_rw(
                            VsockGuestAddr::from_conn_key(*guest_cid, key),
                            conn.fwd_cnt(),
                            &read_buf[..nbytes],
                        );
                        permit.write(&header, &data);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        break ReadOutcome::Continue;
                    }
                    Err(e) => {
                        error!(
                            log,
                            "vsock backend socket read failed: {e}";
                            "key" => ?key,
                            "conn" => ?conn,
                        );

                        let packet = VsockPacket::new_reset(
                            VsockGuestAddr::from_conn_key(*guest_cid, key),
                        );
                        permit.write(&packet.header, &packet.data);
                        remove_on_err = true;
                        break ReadOutcome::Removed;
                    }
                }
            }
        };

        if outcome == ReadOutcome::Eof {
            if let Some(entry) = self.key_to_entry.get_mut(&key) {
                entry.host_eof = true;
            }
        } else if remove_on_err {
            self.remove_conn(key);
        }

        outcome
    }

    /// Arm a connection's underlying socket fd in epoll using `EPOLLONESHOT`.
    fn associate_fd(
        &mut self,
        key: ConnKey,
        fd: RawFd,
        mut interests: PollFlags,
    ) {
        if self.key_to_entry.get(&key).is_some_and(|entry| entry.host_eof) {
            interests.remove(PollFlags::POLLIN);
        }

        if interests.is_empty() {
            return;
        }

        let epoll_events =
            poll_flags_to_epoll(interests) | libc::EPOLLONESHOT as u32;

        let (token, is_registered) = match self.key_to_entry.get(&key) {
            Some(entry) if entry.fd == fd => (entry.token, true),
            Some(old_entry) => {
                let old_token = old_entry.token;
                let old_fd = old_entry.fd;
                self.token_to_key.remove(&old_token);
                unsafe {
                    libc::epoll_ctl(
                        self.epoll_fd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        old_fd,
                        std::ptr::null_mut(),
                    );
                }
                let token = self.alloc_token();
                self.key_to_entry
                    .insert(key, EpollEntry { token, fd, host_eof: false });
                self.token_to_key.insert(token, key);
                (token, false)
            }
            None => {
                let token = self.alloc_token();
                self.key_to_entry
                    .insert(key, EpollEntry { token, fd, host_eof: false });
                self.token_to_key.insert(token, key);
                (token, false)
            }
        };

        let mut ev = libc::epoll_event { events: epoll_events, u64: token };
        let op = if is_registered {
            libc::EPOLL_CTL_MOD
        } else {
            libc::EPOLL_CTL_ADD
        };

        let mut ret = unsafe {
            libc::epoll_ctl(self.epoll_fd.as_raw_fd(), op, fd, &mut ev)
        };

        // Fall back to EPOLL_CTL_ADD if EPOLL_CTL_MOD reports ENOENT.
        if ret < 0 && op == libc::EPOLL_CTL_MOD {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                ret = unsafe {
                    libc::epoll_ctl(
                        self.epoll_fd.as_raw_fd(),
                        libc::EPOLL_CTL_ADD,
                        fd,
                        &mut ev,
                    )
                };
            }
        }

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if let Some(conn) = self.remove_conn(key) {
                error!(
                    &self.log,
                    "vsock epoll_ctl failed: {err}";
                    "key" => ?key,
                    "conn" => ?conn,
                );
                self.send_conn_rst(key);
            }
        }
    }

    /// Enqueue a RST packet for the provided [`ConnKey`].
    fn send_conn_rst(&mut self, key: ConnKey) {
        self.rx.push_back(RxEvent::Reset(key));
    }

    fn quiesce_connections(&mut self) {
        // NB: We are a single-threaded event-loop, therefore any connection
        // that gets put on the quiesce queue should not expire before previous
        // entries have.
        while let Some(conn) = self.quiescing.front() {
            if conn.started.elapsed() <= DEFAULT_QUIESCE_TIMEOUT {
                break;
            }
            let conn = self.quiescing.pop_front().unwrap();
            // It's possible that the guest sent us a RST for the connection
            // since we put it on the quiesce queue.
            if self.remove_conn(conn.key).is_some() {
                // If we have a connection, make sure we send a RST so the
                // guest knows we are done with it.
                self.send_conn_rst(conn.key);
            }
        }
    }

    /// Compute the next `epoll_wait` timeout in milliseconds.
    fn next_poll_timeout_ms(&self) -> libc::c_int {
        let default_ms = DEFAULT_QUIESCE_TIMEOUT.as_millis() as libc::c_int;
        let Some(oldest) = self.quiescing.front() else {
            return default_ms;
        };
        let elapsed = oldest.started.elapsed();
        match DEFAULT_QUIESCE_TIMEOUT.checked_sub(elapsed) {
            Some(rem) => (rem.as_millis() as libc::c_int).saturating_add(1),
            None => 0,
        }
    }

    fn handle_events(&mut self) {
        const MAX_EVENTS: usize = 32;

        let mut events =
            [const { unsafe { std::mem::zeroed::<libc::epoll_event>() } };
                MAX_EVENTS];
        let mut read_buf: Box<[u8]> = vec![0u8; 1024 * 64].into();

        loop {
            let timeout_ms = self.next_poll_timeout_ms();
            let ret = unsafe {
                libc::epoll_wait(
                    self.epoll_fd.as_raw_fd(),
                    events.as_mut_ptr(),
                    MAX_EVENTS as libc::c_int,
                    timeout_ms,
                )
            };

            let nget = if ret < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error().expect(
                    "`raw_os_error` is documented to always return `Some` \
                    when obtained via `last_os_error`",
                ) {
                    // A signal was caught so process the loop again
                    libc::EINTR => continue,
                    libc::EBADF => {
                        // This means our event loop is effectively no longer
                        // serviceable and the vsock device is useless.
                        error!(
                            &self.log,
                            "vsock epoll fd is no longer valid: {err}"
                        );
                        return;
                    }
                    _ => {
                        error!(&self.log, "vsock epoll_wait returned: {err}");
                        continue;
                    }
                }
            } else {
                ret as usize
            };

            assert!(
                nget <= events.len(),
                "epoll_wait returned more events than requested"
            );

            let mut should_pause = false;
            for event in &events[..nget] {
                let token = event.u64;
                let ev_flags = event.events;

                if token == WAKEUP_TOKEN {
                    if self.handle_wakeup_event() {
                        should_pause = true;
                    }
                } else if let Some(&key) = self.token_to_key.get(&token) {
                    self.handle_fd_event(key, ev_flags, &mut read_buf);
                }
            }

            // Cleanup any connections waiting to be reaped
            self.quiesce_connections();

            // Process any pending rx events
            self.process_pending_rx();

            // `[Lifecycle::pause]` has been requested so we hang out waiting
            // for further instruction on our pause channel.
            if should_pause {
                return;
            }
        }
    }

    fn poller_loop(&mut self) {
        self.start_barrier.wait();

        loop {
            // We are running!
            self.state.set_running();

            // Handle events until we are told to pause.
            self.handle_events();

            // Transition to stopped and await next steps.
            self.state.set_stopped();

            loop {
                match self.pause_rx.recv() {
                    Ok(PausedCmd::Resume) => break,
                    Ok(PausedCmd::Reset { oneshot }) => {
                        self.reset();
                        oneshot.send(()).unwrap();
                    }
                    Ok(PausedCmd::Halt) => {
                        self.reset();
                        return;
                    }
                    Err(_) => {
                        error!(
                            &self.log,
                            "all VsockPoller pause_tx senders have been dropped"
                        );
                        return;
                    }
                }
            }
        }
    }

    fn reset(&mut self) {
        let keys: Vec<ConnKey> = self.connections.keys().copied().collect();
        for key in keys {
            self.remove_conn(key);
        }
        self.key_to_entry.clear();
        self.token_to_key.clear();
        self.rx.clear();
        self.rx_blocked.clear();
        self.quiescing.clear();
        self.queues.clear_rx_chain();
    }
}

impl VsockGuestAddr {
    /// Helper function to construct a [`VsockGuestAddr`] from a guest context
    /// ID and a [`ConnKey`].
    fn from_conn_key(guest_cid: GuestCid, key: ConnKey) -> Self {
        Self { guest_cid, src_port: key.host_port, dst_port: key.guest_port }
    }
}

#[cfg(test)]
mod test {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::time::Duration;

    use iddqd::IdHashMap;
    use zerocopy::{FromBytes, IntoBytes};

    use crate::hw::virtio::testutil::{QueueWriter, TestVirtQueues, VqSize};
    use crate::hw::virtio::vsock::{VsockVq, VSOCK_RX_QUEUE, VSOCK_TX_QUEUE};
    use crate::vsock::packet::{
        VsockPacketFlags, VsockPacketHeader, VsockPacketOp, VsockSocketType,
    };
    use crate::vsock::proxy::{VsockPortMapping, CONN_TX_BUF_SIZE};
    use crate::vsock::{GuestCid, VSOCK_HOST_CID};

    use super::VsockPoller;

    fn test_logger() -> slog::Logger {
        use slog::Drain;
        let decorator = slog_term::TermDecorator::new().stderr().build();
        let drain = slog_term::FullFormat::new(decorator).build().fuse();
        let drain = slog_async::Async::new(drain).build().fuse();
        slog::Logger::root(drain, slog::o!("component" => "vsock-test"))
    }

    const QUEUE_SIZE: u16 = 64;
    const PAGE_SIZE: u64 = 0x1000;

    /// Bind a TCP listener on an ephemeral port and return it along with an
    /// `IdHashMap<VsockPortMapping>` that maps `vsock_port` to the listener's
    /// actual address.
    fn bind_test_backend(
        vsock_port: u32,
    ) -> (TcpListener, IdHashMap<VsockPortMapping>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut backends = IdHashMap::new();
        backends.insert_overwrite(VsockPortMapping::new(vsock_port, addr));
        (listener, backends)
    }

    /// Test harness for vsock poller tests using shared testutil
    /// infrastructure.
    struct VsockTestHarness {
        tvqs: TestVirtQueues,
        rx_writer: QueueWriter,
        tx_writer: QueueWriter,
    }

    impl VsockTestHarness {
        fn new() -> Self {
            let tvqs = TestVirtQueues::new(&[
                VqSize::new(QUEUE_SIZE), // RX
                VqSize::new(QUEUE_SIZE), // TX
                VqSize::new(1),          // Event
            ]);

            // RX and TX use separate data regions
            let rx_writer = tvqs.writer(VSOCK_RX_QUEUE as usize, 0);
            let tx_writer =
                tvqs.writer(VSOCK_TX_QUEUE as usize, PAGE_SIZE * 16);

            Self { tvqs, rx_writer, tx_writer }
        }

        fn make_vsock_vq(&self) -> VsockVq {
            let queues: Vec<_> =
                self.tvqs.queues().iter().map(|q| q.clone()).collect();
            let acc = self.tvqs.mem_acc().child(Some("vsock-vq".to_string()));
            VsockVq::new(queues, acc)
        }

        /// Add a writable descriptor to the RX queue and publish it.
        fn add_rx_writable(&mut self, len: u32) -> u16 {
            let d = self.rx_writer.add_writable(self.tvqs.mem_acc(), len);
            self.rx_writer.publish_avail(self.tvqs.mem_acc(), d);
            d
        }

        /// Add a readable descriptor to the TX queue.
        fn add_tx_readable(&mut self, data: &[u8]) -> u16 {
            self.tx_writer.add_readable(self.tvqs.mem_acc(), data)
        }

        /// Publish a descriptor on the TX queue.
        fn publish_tx(&mut self, head: u16) {
            self.tx_writer.publish_avail(self.tvqs.mem_acc(), head);
        }

        /// Chain two TX descriptors together.
        fn chain_tx(&mut self, from: u16, to: u16) {
            self.tx_writer.chain(self.tvqs.mem_acc(), from, to);
        }

        /// Reset TX writer cursors for reuse.
        fn reset_tx_cursors(&mut self) {
            self.tx_writer.reset_cursors();
        }

        /// Reset RX writer cursors for reuse.
        fn reset_rx_cursors(&mut self) {
            self.rx_writer.reset_cursors();
        }

        /// Read a vsock packet header and data from a used ring entry.
        fn read_vsock_packet(
            &self,
            used_index: u16,
        ) -> (VsockPacketHeader, Vec<u8>) {
            let mem_acc = self.tvqs.mem_acc();
            let elem = self.rx_writer.read_used_elem(mem_acc, used_index);
            let desc_id = elem.id as u16;
            let total_len = elem.len as usize;

            // Read the entire buffer (header + data)
            let buf =
                self.rx_writer.read_desc_data(mem_acc, desc_id, total_len);

            // Parse header from the first bytes
            let hdr_size = std::mem::size_of::<VsockPacketHeader>();
            let (hdr, data) = buf.split_at(hdr_size);
            let hdr = VsockPacketHeader::read_from_bytes(hdr)
                .expect("buffer should contain valid header");

            (hdr, data.to_vec())
        }

        fn rx_used_idx(&self) -> u16 {
            self.rx_writer.used_idx(self.tvqs.mem_acc())
        }

        fn tx_used_idx(&self) -> u16 {
            self.tx_writer.used_idx(self.tvqs.mem_acc())
        }
    }

    /// Helper: serialize a VsockPacketHeader to bytes.
    fn hdr_as_bytes(hdr: &VsockPacketHeader) -> &[u8] {
        hdr.as_bytes()
    }

    /// Spin until a condition is met, with a timeout.
    fn wait_for_condition<F>(mut f: F, timeout_ms: u64)
    where
        F: FnMut() -> bool,
    {
        let start = std::time::Instant::now();
        let timeout = Duration::from_millis(timeout_ms);
        while !f() {
            if start.elapsed() > timeout {
                panic!("timed out waiting for condition");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn request_receives_response() {
        let vsock_port = 3000;
        let guest_port = 1234;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (_listener, backends) = bind_test_backend(vsock_port);

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        harness.add_rx_writable(256);

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut hdr = VsockPacketHeader::new();
        hdr.set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        let (resp_hdr, _) = harness.read_vsock_packet(0);
        assert_eq!(resp_hdr.op(), Some(VsockPacketOp::Response));
        assert_eq!(resp_hdr.src_cid(), VSOCK_HOST_CID);
        assert_eq!(resp_hdr.dst_cid(), guest_cid.get());
        assert_eq!(resp_hdr.src_port(), vsock_port);
        assert_eq!(resp_hdr.dst_port(), guest_port);
        assert_eq!(resp_hdr.socket_type(), Some(VsockSocketType::Stream));

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn rw_with_invalid_socket_type_receives_rst() {
        let guest_cid = GuestCid::try_from(50).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            IdHashMap::new(),
        )
        .unwrap();

        harness.add_rx_writable(256);

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut hdr = VsockPacketHeader::new();
        hdr.set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(5555)
            .set_dst_port(8080)
            .set_len(0)
            .set_socket_type(VsockSocketType::InvalidTestValue)
            .set_op(VsockPacketOp::ReadWrite)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        let (resp_hdr, _) = harness.read_vsock_packet(0);
        assert_eq!(resp_hdr.op(), Some(VsockPacketOp::Reset));
        assert_eq!(resp_hdr.src_cid(), VSOCK_HOST_CID);
        assert_eq!(resp_hdr.dst_cid(), guest_cid.get());
        assert_eq!(resp_hdr.src_port(), 8080);
        assert_eq!(resp_hdr.dst_port(), 5555);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn request_then_rw_delivers_data() {
        let vsock_port = 3000;
        let guest_port = 1234;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..4 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // Send REQUEST
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        // Accept TCP connection and wait for RESPONSE
        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Send RW packet with data payload
        let payload = b"hello from guest via vsock!";
        let mut rw_hdr = VsockPacketHeader::new();
        rw_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(payload.len() as u32)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::ReadWrite)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_hdr = harness.add_tx_readable(hdr_as_bytes(&rw_hdr));
        let d_body = harness.add_tx_readable(payload);
        harness.chain_tx(d_hdr, d_body);
        harness.publish_tx(d_hdr);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        // Read from accepted TCP stream and verify
        let mut buf = vec![0u8; payload.len()];
        accepted.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, payload);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn credit_update_sent_after_flushing_half_buffer() {
        let vsock_port = 4000;
        let guest_port = 2000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        // Provide plenty of RX descriptors for RESPONSE + credit updates
        for _ in 0..16 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // Establish connection
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Send enough data to exceed half the buffer capacity (64KB).
        let chunk_size = 8192;
        let num_chunks = (CONN_TX_BUF_SIZE / 2) / chunk_size + 1;
        let payload = vec![0xAB_u8; chunk_size];
        let total_sent = num_chunks * chunk_size;

        for _ in 0..num_chunks {
            harness.reset_tx_cursors();

            let mut rw_hdr = VsockPacketHeader::new();
            rw_hdr
                .set_src_cid(guest_cid)
                .set_dst_cid_raw(VSOCK_HOST_CID)
                .set_src_port(guest_port)
                .set_dst_port(vsock_port)
                .set_len(payload.len() as u32)
                .set_socket_type(VsockSocketType::Stream)
                .set_op(VsockPacketOp::ReadWrite)
                .set_buf_alloc(65536)
                .set_fwd_cnt(0);

            let d_hdr = harness.add_tx_readable(hdr_as_bytes(&rw_hdr));
            let d_body = harness.add_tx_readable(&payload);

            let expected_tx = harness.tx_used_idx() + 1;
            harness.chain_tx(d_hdr, d_body);
            harness.publish_tx(d_hdr);

            notify.queue_notify(VSOCK_TX_QUEUE).unwrap();
            wait_for_condition(|| harness.tx_used_idx() >= expected_tx, 5000);
        }

        // Drain the data from the accepted socket to confirm it arrived
        let mut buf = vec![0u8; total_sent];
        accepted.read_exact(&mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0xAB));

        // Look for a CREDIT_UPDATE in the RX used entries
        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);
        let rx_used = harness.rx_used_idx();

        let mut found_credit_update = false;
        for i in 1..rx_used {
            let (hdr, _) = harness.read_vsock_packet(i);
            if hdr.op() == Some(VsockPacketOp::CreditUpdate) {
                assert_eq!(hdr.src_cid(), VSOCK_HOST_CID);
                assert_eq!(hdr.dst_cid(), guest_cid.get());
                assert_eq!(hdr.src_port(), vsock_port);
                assert_eq!(hdr.dst_port(), guest_port);
                assert_eq!(hdr.buf_alloc(), CONN_TX_BUF_SIZE as u32);
                found_credit_update = true;
                break;
            }
        }
        assert!(found_credit_update, "expected a CREDIT_UPDATE on RX queue");

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn rst_removes_established_connection() {
        let vsock_port = 5000;
        let guest_port = 3000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..4 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // Send REQUEST
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Send RST
        let mut rst_hdr = VsockPacketHeader::new();
        rst_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Reset)
            .set_buf_alloc(0)
            .set_fwd_cnt(0);

        let d_rst = harness.add_tx_readable(hdr_as_bytes(&rst_hdr));
        harness.publish_tx(d_rst);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        // Wait for the RST to be consumed
        wait_for_condition(|| harness.tx_used_idx() >= 2, 5000);

        // Verify the TCP connection was closed by reading from the accepted
        // stream.
        let mut buf = [0u8; 1];
        let result = accepted.read(&mut buf);
        match result {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("expected EOF or error, got {n} bytes"),
        }

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn end_to_end_guest_to_host() {
        let vsock_port = 7000;
        let guest_port = 5000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..8 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // Write REQUEST packet into TX queue
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Guest->Host: send RW packet with payload
        let payload = b"hello from guest via vsock end-to-end!";
        let mut rw_hdr = VsockPacketHeader::new();
        rw_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(payload.len() as u32)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::ReadWrite)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_hdr = harness.add_tx_readable(hdr_as_bytes(&rw_hdr));
        let d_body = harness.add_tx_readable(payload);
        harness.chain_tx(d_hdr, d_body);
        harness.publish_tx(d_hdr);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut buf = vec![0u8; payload.len()];
        accepted.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, payload, "guest->host data mismatch");

        // Host->Guest: write data into accepted TCP stream
        let host_payload = b"reply from host via vsock!";
        accepted.write_all(host_payload).unwrap();
        accepted.flush().unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let (resp_hdr, host_buf) = harness.read_vsock_packet(1);
        assert_eq!(resp_hdr.op(), Some(VsockPacketOp::ReadWrite));
        assert_eq!(resp_hdr.src_port(), vsock_port);
        assert_eq!(resp_hdr.dst_port(), guest_port);
        assert_eq!(&host_buf, host_payload, "host->guest data mismatch");

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn rx_blocked_resumes_when_descriptors_available() {
        let vsock_port = 6000;
        let guest_port = 4000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        // Provide only one RX descriptor, just enough for the RESPONSE.
        harness.add_rx_writable(4096);

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // Send REQUEST
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // The RESPONSE consumed the only RX descriptor. Write data from
        // the host side.
        let host_data = b"data from the host side";
        accepted.write_all(host_data).unwrap();
        accepted.flush().unwrap();

        // Give the poller time to attempt delivery (and get blocked)
        std::thread::sleep(Duration::from_millis(100));

        // Verify no new used entries appeared (still just the RESPONSE)
        assert_eq!(harness.rx_used_idx(), 1);

        // Add new RX descriptors and notify
        harness.reset_rx_cursors();
        harness.add_rx_writable(4096);
        notify.queue_notify(VSOCK_RX_QUEUE).unwrap();

        // Wait for the data to be delivered
        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let (rw_hdr, payload) = harness.read_vsock_packet(1);
        assert_eq!(rw_hdr.op(), Some(VsockPacketOp::ReadWrite));
        assert_eq!(rw_hdr.src_port(), vsock_port);
        assert_eq!(rw_hdr.dst_port(), guest_port);
        assert_eq!(&payload, host_data);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn end_to_end_large_data() {
        let total_bytes: usize = 10 * 1024 * 1024;

        let vsock_port = 8000;
        let guest_port = 6000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..8 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let buf_alloc = total_bytes as u32 * 2;

        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(buf_alloc)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        let guest_data: Vec<u8> =
            (0..total_bytes).map(|i| (i % 251) as u8).collect();

        let bytes_read = Arc::new(AtomicUsize::new(0));
        let tcp_reader = {
            let mut stream = accepted.try_clone().unwrap();
            let len = total_bytes;
            let progress = Arc::clone(&bytes_read);
            std::thread::spawn(move || {
                let mut result = Vec::with_capacity(len);
                let mut chunk = vec![0u8; 65536];
                let mut total = 0;
                while total < len {
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0, "unexpected EOF after {total}/{len}");
                    result.extend_from_slice(&chunk[..n]);
                    total += n;
                    progress.store(total, Ordering::Release);
                }
                result
            })
        };

        let chunk_size = 4096;
        let batch_packets = 8;
        let mut guest_sent = 0usize;
        let mut tx_consumed = 1u16;

        while guest_sent < total_bytes {
            let remaining = (total_bytes - guest_sent).div_ceil(chunk_size);
            let this_batch = std::cmp::min(batch_packets, remaining);
            let after_send = guest_sent + this_batch * chunk_size;
            loop {
                let read = bytes_read.load(Ordering::Acquire);
                if after_send <= read + CONN_TX_BUF_SIZE {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }

            harness.reset_tx_cursors();

            for i in 0..this_batch {
                let offset = guest_sent + i * chunk_size;
                let end = std::cmp::min(offset + chunk_size, total_bytes);
                let payload = &guest_data[offset..end];

                let mut rw_hdr = VsockPacketHeader::new();
                rw_hdr
                    .set_src_cid(guest_cid)
                    .set_dst_cid_raw(VSOCK_HOST_CID)
                    .set_src_port(guest_port)
                    .set_dst_port(vsock_port)
                    .set_len(payload.len() as u32)
                    .set_socket_type(VsockSocketType::Stream)
                    .set_op(VsockPacketOp::ReadWrite)
                    .set_buf_alloc(buf_alloc)
                    .set_fwd_cnt(0);

                let d_hdr = harness.add_tx_readable(hdr_as_bytes(&rw_hdr));
                let d_body = harness.add_tx_readable(payload);
                harness.chain_tx(d_hdr, d_body);
                harness.publish_tx(d_hdr);
            }

            notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

            tx_consumed += this_batch as u16;
            wait_for_condition(|| harness.tx_used_idx() >= tx_consumed, 10000);

            guest_sent += this_batch * chunk_size;
            if guest_sent > total_bytes {
                guest_sent = total_bytes;
            }
        }

        let received = tcp_reader.join().unwrap();
        assert_eq!(received.len(), total_bytes);
        assert!(received == guest_data, "guest->host data mismatch");

        let host_data: Vec<u8> =
            (0..total_bytes).map(|i| ((i + 7) % 251) as u8).collect();

        let tcp_writer = {
            let mut stream = accepted.try_clone().unwrap();
            let data = host_data.clone();
            std::thread::spawn(move || {
                stream.write_all(&data).unwrap();
            })
        };

        let mut host_to_guest = Vec::with_capacity(total_bytes);
        let mut rx_next_used = harness.rx_used_idx();
        let rx_batch = 16u16;
        let mut descs_outstanding = 0u16;

        while host_to_guest.len() < total_bytes {
            if descs_outstanding == 0 {
                harness.reset_rx_cursors();

                for _ in 0..rx_batch {
                    harness.add_rx_writable(4096);
                    descs_outstanding += 1;
                }
                notify.queue_notify(VSOCK_RX_QUEUE).unwrap();
            }

            wait_for_condition(|| harness.rx_used_idx() > rx_next_used, 10000);

            let current_used = harness.rx_used_idx();
            while rx_next_used < current_used {
                let (hdr, data) = harness.read_vsock_packet(rx_next_used);
                rx_next_used += 1;
                descs_outstanding -= 1;

                if hdr.op() == Some(VsockPacketOp::ReadWrite) {
                    host_to_guest.extend_from_slice(&data);
                }
            }
        }

        tcp_writer.join().unwrap();
        assert_eq!(host_to_guest.len(), total_bytes);
        assert!(host_to_guest == host_data, "host->guest data mismatch");

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn host_socket_eof_sends_shutdown() {
        let vsock_port = 9000;
        let guest_port = 7000;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..4 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let accepted = listener.accept().unwrap().0;
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Close the host-side socket to produce EOF
        drop(accepted);

        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let (hdr, _data) = harness.read_vsock_packet(1);
        assert_eq!(hdr.op(), Some(VsockPacketOp::Shutdown));
        assert_eq!(hdr.src_cid(), VSOCK_HOST_CID);
        assert_eq!(hdr.dst_cid(), guest_cid.get());
        assert_eq!(hdr.src_port(), vsock_port);
        assert_eq!(hdr.dst_port(), guest_port);
        assert_eq!(
            hdr.flags(),
            VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_SEND
                | VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_RECEIVE
        );

        // Since we don't send a RST from the guest-side, the host-side should
        // send us one after `DEFAULT_QUIESCE_TIMEOUT`.
        wait_for_condition(|| harness.rx_used_idx() >= 3, 5000);

        let (hdr, _data) = harness.read_vsock_packet(2);
        assert_eq!(hdr.op(), Some(VsockPacketOp::Reset));
        assert_eq!(hdr.src_cid(), VSOCK_HOST_CID);
        assert_eq!(hdr.dst_cid(), guest_cid.get());
        assert_eq!(hdr.src_port(), vsock_port);
        assert_eq!(hdr.dst_port(), guest_port);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn end_to_end_guest_to_host_closes_half_open() {
        let vsock_port = 9300;
        let guest_port = 7300;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..8 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let _accepted = listener.accept().unwrap().0;
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        let payload = b"hello from guest via vsock end-to-end!";
        let mut rw_hdr = VsockPacketHeader::new();
        rw_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(payload.len() as u32)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::ReadWrite)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_hdr = harness.add_tx_readable(hdr_as_bytes(&rw_hdr));
        let d_body = harness.add_tx_readable(payload);
        harness.chain_tx(d_hdr, d_body);
        harness.publish_tx(d_hdr);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut shutdown_hdr = VsockPacketHeader::new();
        shutdown_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Shutdown)
            .set_flags(
                VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_SEND
                    | VsockPacketFlags::VIRTIO_VSOCK_SHUTDOWN_F_RECEIVE,
            )
            .set_buf_alloc(0)
            .set_fwd_cnt(0);

        let d_sd = harness.add_tx_readable(hdr_as_bytes(&shutdown_hdr));
        harness.publish_tx(d_sd);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let (rst_hdr, _) = harness.read_vsock_packet(1);
        assert_eq!(rst_hdr.op(), Some(VsockPacketOp::Reset));
        assert_eq!(rst_hdr.src_cid(), VSOCK_HOST_CID);
        assert_eq!(rst_hdr.dst_cid(), guest_cid.get());
        assert_eq!(rst_hdr.src_port(), vsock_port);
        assert_eq!(rst_hdr.dst_port(), guest_port);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn reset_clears_connections() {
        let vsock_port = 9400;
        let guest_port = 7400;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..4 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Pause then reset.
        notify.pause().unwrap();
        notify.wait_stopped();
        notify.reset();

        // The host-side TCP socket should now be closed because the poller
        // dropped all connections during reset.
        let mut buf = [0u8; 1];
        match accepted.read(&mut buf) {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("expected EOF or error, got {n} bytes"),
        }

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn pause_resume_preserves_connections() {
        let vsock_port = 9500;
        let guest_port = 7500;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..8 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted = listener.accept().unwrap().0;
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Pause and resume — connection state should survive.
        notify.pause().unwrap();
        notify.wait_stopped();
        notify.resume();

        let host_payload = b"data after resume";
        accepted.write_all(host_payload).unwrap();
        accepted.flush().unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let (rw_hdr, data) = harness.read_vsock_packet(1);
        assert_eq!(rw_hdr.op(), Some(VsockPacketOp::ReadWrite));
        assert_eq!(&data, host_payload);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn halt_from_paused() {
        let guest_cid = GuestCid::try_from(50).unwrap();

        let harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            IdHashMap::new(),
        )
        .unwrap();

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }

    #[test]
    fn reconnect_after_reset_and_multiple_pause_resume() {
        let vsock_port = 9600;
        let guest_port = 7600;
        let guest_cid = GuestCid::try_from(50).unwrap();
        let (listener, backends) = bind_test_backend(vsock_port);
        listener.set_nonblocking(false).unwrap();

        let mut harness = VsockTestHarness::new();
        let vq = harness.make_vsock_vq();
        let log = test_logger();
        let start_barrier = Arc::new(Barrier::new(2));
        let poller = VsockPoller::new(
            log,
            start_barrier.clone(),
            guest_cid,
            vq,
            backends,
        )
        .unwrap();

        for _ in 0..8 {
            harness.add_rx_writable(4096);
        }

        let notify = poller.notify_handle();
        let handle = poller.run();
        start_barrier.wait();

        // First connection
        let mut req_hdr = VsockPacketHeader::new();
        req_hdr
            .set_src_cid(guest_cid)
            .set_dst_cid_raw(VSOCK_HOST_CID)
            .set_src_port(guest_port)
            .set_dst_port(vsock_port)
            .set_len(0)
            .set_socket_type(VsockSocketType::Stream)
            .set_op(VsockPacketOp::Request)
            .set_buf_alloc(65536)
            .set_fwd_cnt(0);

        let d_tx = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let _accepted1 = listener.accept().unwrap().0;
        wait_for_condition(|| harness.rx_used_idx() >= 1, 5000);

        // Pause, reset, resume, then pause/resume again.
        notify.pause().unwrap();
        notify.wait_stopped();
        notify.reset();
        notify.resume();

        notify.pause().unwrap();
        notify.wait_stopped();
        notify.resume();

        // Reconnect using the exact same (host_port, guest_port) ConnKey.
        let d_tx2 = harness.add_tx_readable(hdr_as_bytes(&req_hdr));
        harness.publish_tx(d_tx2);
        notify.queue_notify(VSOCK_TX_QUEUE).unwrap();

        let mut accepted2 = listener.accept().unwrap().0;
        accepted2.set_nonblocking(false).unwrap();
        accepted2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait_for_condition(|| harness.rx_used_idx() >= 2, 5000);

        let host_payload = b"second session payload";
        accepted2.write_all(host_payload).unwrap();
        accepted2.flush().unwrap();

        wait_for_condition(|| harness.rx_used_idx() >= 3, 5000);
        let (rw_hdr, data) = harness.read_vsock_packet(2);
        assert_eq!(rw_hdr.op(), Some(VsockPacketOp::ReadWrite));
        assert_eq!(&data, host_payload);

        notify.pause().unwrap();
        notify.halt();
        handle.join().unwrap();
    }
}
