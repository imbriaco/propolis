// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exhaustive `propolis-server` + live-migration conformance test suite on
//! Linux `/dev/kvm`.
//!
//! Spawns real `propolis-server` child processes against synthetic x86 bootrom
//! images and exercises the Dropshot HTTP/WebSocket API, VM state machine,
//! 4 MiB bootrom loading, reboot with CMOS persistence, NMI injection into a
//! 64-bit guest, ACPI power-button graceful shutdown, live migration under
//! continuous dirty-RAM load, and migration failure recovery + retry.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use propolis_api_types::instance::{
    InstanceEnsureRequest, InstanceGetResponse, InstanceInitializationMethod,
    InstanceMetadata, InstanceProperties, InstanceState,
    InstanceStateMonitorRequest, InstanceStateMonitorResponse,
    InstanceStateRequested, ReplacementComponent,
};
use propolis_api_types::instance_spec::components::backends::VirtioNetworkBackend;
use propolis_api_types::instance_spec::components::board::{
    Board, Chipset, CpuTopology, GuestHypervisorInterface, I440Fx,
};
use propolis_api_types::instance_spec::components::devices::{
    SerialPort, SerialPortNumber,
};
use propolis_api_types::instance_spec::{Component, InstanceSpec, SpecKey};
use propolis_api_types::migration::{
    InstanceMigrateStatusResponse, MigrationState,
};
use propolis_api_types::serial::InstanceSerialConsoleHistoryResponse;
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use reqwest::StatusCode;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

const KB: usize = 1024;
const MB: usize = 1024 * KB;

/// Returns true if `/dev/kvm` can be opened for read/write in this environment.
fn have_kvm() -> bool {
    fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

/// Picks an unused localhost TCP port by binding an ephemeral socket and
/// dropping it immediately before handing the address to `propolis-server`.
fn alloc_localhost_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral localhost port");
    listener.local_addr().expect("read ephemeral local_addr")
}

/// Simple RAII temporary directory without extra dev-dependency crates.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "propolis-kvm-conformance-{prefix}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create test tempdir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A managed `propolis-server` subprocess with redirected stdout/stderr files
/// (never unread pipes) and automatic teardown on drop.
struct TestServer {
    _dir: TempDir,
    addr: SocketAddr,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    child: Child,
    client: ServerClient,
}

impl TestServer {
    async fn start(label: &str, rom_bytes: &[u8]) -> Self {
        let dir = TempDir::new(label);
        let rom_path = dir.path().join("bootrom.bin");
        fs::write(&rom_path, rom_bytes).expect("write bootrom image");

        let stdout_path = dir.path().join("server.stdout.log");
        let stderr_path = dir.path().join("server.stderr.log");
        let stdout_file =
            File::create(&stdout_path).expect("create stdout log");
        let stderr_file =
            File::create(&stderr_path).expect("create stderr log");

        let addr = alloc_localhost_addr();
        let bin = env!("CARGO_BIN_EXE_propolis-server");
        let child = Command::new(bin)
            .arg("run")
            .arg(&rom_path)
            .arg(addr.to_string())
            .arg("--metric-addr")
            .arg("disable")
            .arg("--log-level")
            .arg("debug")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {bin}: {e}"));

        let client = ServerClient::new(addr);
        let mut server =
            Self { _dir: dir, addr, stdout_path, stderr_path, child, client };
        server.wait_ready(Duration::from_secs(15)).await;
        server
    }

    async fn wait_ready(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) =
                self.child.try_wait().expect("poll propolis-server child")
            {
                panic!(
                    "propolis-server exited prematurely with {status}\n{}",
                    self.read_logs()
                );
            }
            if self.client.try_instance_get().await.is_ok() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for propolis-server at {}\n{}",
                self.addr,
                self.read_logs()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn client(&self) -> &ServerClient {
        &self.client
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn assert_alive(&mut self) {
        if let Some(status) =
            self.child.try_wait().expect("poll propolis-server child")
        {
            panic!(
                "propolis-server at {} unexpectedly exited with {status}\n{}",
                self.addr,
                self.read_logs()
            );
        }
    }

    fn read_logs(&self) -> String {
        let out = fs::read_to_string(&self.stdout_path).unwrap_or_default();
        let err = fs::read_to_string(&self.stderr_path).unwrap_or_default();
        format!(
            "=== propolis-server ({}) stdout ===\n{out}\n=== propolis-server ({}) stderr ===\n{err}",
            self.addr, self.addr
        )
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Thin HTTP + WebSocket client targeting the latest `propolis-server` API.
#[derive(Clone)]
struct ServerClient {
    http: reqwest::Client,
    addr: SocketAddr,
    api_version: String,
}

impl ServerClient {
    fn new(addr: SocketAddr) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("build reqwest client");
        let api_version = propolis_server_api::latest_version().to_string();
        Self { http, addr, api_version }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> reqwest::RequestBuilder {
        self.http
            .request(method, self.url(path))
            .header(omicron_common::api::VERSION_HEADER, &self.api_version)
    }

    async fn try_instance_get(
        &self,
    ) -> Result<reqwest::Response, reqwest::Error> {
        self.request(reqwest::Method::GET, "/instance").send().await
    }

    async fn instance_ensure(
        &self,
        req: &InstanceEnsureRequest,
    ) -> reqwest::Response {
        let body = serde_json::to_vec(req).expect("serialize ensure request");
        self.request(reqwest::Method::PUT, "/instance")
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .expect("send PUT /instance")
    }

    async fn instance_get_raw(&self) -> reqwest::Response {
        self.request(reqwest::Method::GET, "/instance")
            .send()
            .await
            .expect("send GET /instance")
    }

    async fn instance_get(&self) -> InstanceGetResponse {
        let resp = self.instance_get_raw().await;
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read GET /instance body");
        assert_eq!(
            status,
            StatusCode::OK,
            "GET /instance failed ({status}): {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).expect("parse InstanceGetResponse")
    }

    async fn instance_state_monitor(
        &self,
        gen: u64,
    ) -> Result<InstanceStateMonitorResponse, (StatusCode, String)> {
        let body = serde_json::to_vec(&InstanceStateMonitorRequest { gen })
            .expect("serialize state monitor request");
        let resp = self
            .request(reqwest::Method::GET, "/instance/state-monitor")
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .expect("send GET /instance/state-monitor");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read state-monitor body");
        if status == StatusCode::OK {
            Ok(serde_json::from_slice(&bytes)
                .expect("parse InstanceStateMonitorResponse"))
        } else {
            Err((status, String::from_utf8_lossy(&bytes).into_owned()))
        }
    }

    async fn instance_state_put(
        &self,
        requested: InstanceStateRequested,
    ) -> reqwest::Response {
        let body = serde_json::to_vec(&requested)
            .expect("serialize InstanceStateRequested");
        self.request(reqwest::Method::PUT, "/instance/state")
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .expect("send PUT /instance/state")
    }

    async fn instance_issue_nmi(
        &self,
        timeout: Duration,
    ) -> Result<reqwest::Response, reqwest::Error> {
        self.request(reqwest::Method::POST, "/instance/nmi")
            .timeout(timeout)
            .send()
            .await
    }

    async fn instance_migrate_status(&self) -> InstanceMigrateStatusResponse {
        let resp = self
            .request(reqwest::Method::GET, "/instance/migration-status")
            .send()
            .await
            .expect("send GET /instance/migration-status");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read migration-status body");
        assert_eq!(
            status,
            StatusCode::OK,
            "GET /instance/migration-status failed ({status}): {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes)
            .expect("parse InstanceMigrateStatusResponse")
    }

    async fn serial_history(
        &self,
        from_start: u64,
    ) -> InstanceSerialConsoleHistoryResponse {
        let path = format!("/instance/serial/history?from_start={from_start}");
        let resp = self
            .request(reqwest::Method::GET, &path)
            .send()
            .await
            .expect("send GET /instance/serial/history");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read serial history body");
        assert_eq!(
            status,
            StatusCode::OK,
            "GET {path} failed ({status}): {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes)
            .expect("parse InstanceSerialConsoleHistoryResponse")
    }

    async fn wait_for_state(
        &self,
        expected: InstanceState,
        timeout: Duration,
        server_logs: impl Fn() -> String,
    ) {
        let deadline = Instant::now() + timeout;
        loop {
            let state = self.instance_get().await.instance.state;
            if state == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for instance state {expected:?} (last={state:?})\n{}",
                server_logs()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_serial_contains(
        &self,
        needle: &str,
        timeout: Duration,
        server_logs: impl Fn() -> String,
    ) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let hist = self.serial_history(0).await;
            let last = String::from_utf8_lossy(&hist.data).into_owned();
            if last.contains(needle) {
                return last;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for serial output containing {needle:?}; got {last:?}\n{}",
                server_logs()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn connect_serial_ws(
        &self,
        query: &str,
    ) -> tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    > {
        let url = format!("ws://{}/instance/serial{query}", self.addr);
        let mut req = url.into_client_request().expect("build ws request");
        req.headers_mut().insert(
            omicron_common::api::VERSION_HEADER,
            HeaderValue::from_str(&self.api_version).expect("valid version"),
        );
        let (ws, _) = tokio_tungstenite::connect_async(req)
            .await
            .expect("connect /instance/serial websocket");
        ws
    }
}

fn default_properties(name: &str) -> InstanceProperties {
    InstanceProperties {
        id: Uuid::new_v4(),
        name: name.to_string(),
        description: format!("conformance test instance {name}"),
        metadata: InstanceMetadata {
            silo_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            sled_id: Uuid::new_v4(),
            sled_serial: "CONFORMANCE-001".to_string(),
            sled_revision: 1,
            sled_model: "kvm-conformance".to_string(),
        },
    }
}

fn default_spec(cpus: u16, memory_mb: u64) -> InstanceSpec {
    let mut components = BTreeMap::new();
    components.insert(
        SpecKey::Name("com1".to_string()),
        Component::SerialPort(SerialPort { num: SerialPortNumber::Com1 }),
    );
    InstanceSpec {
        board: Board {
            cpus,
            memory_mb,
            chipset: Chipset::I440Fx(I440Fx { enable_pcie: false }),
            guest_hv_interface: GuestHypervisorInterface::default(),
            cpuid: None,
            cpu_topology: CpuTopology::legacy_single_thread_sockets(cpus),
        },
        components,
        smbios: None,
    }
}

fn ensure_spec_request(
    properties: InstanceProperties,
    cpus: u16,
    memory_mb: u64,
) -> InstanceEnsureRequest {
    InstanceEnsureRequest {
        properties,
        init: InstanceInitializationMethod::Spec {
            spec: default_spec(cpus, memory_mb),
        },
    }
}

// ============================================================================
// x86 Guest Bootrom Builders
// ============================================================================

/// Creates a ROM image of `rom_size` bytes (must be >= 64 KiB and a multiple
/// of 4 KiB) with:
/// - Reset vector at `0xffff_fff0` jumping to `0xffff_0000`
/// - GDT at `0xffff_0200` with selectors:
///   - `0x08`: 32-bit flat code
///   - `0x10`: 32-bit/64-bit flat data
///   - `0x18`: 64-bit flat code
/// - 16-bit real-mode -> 32-bit flat protected-mode trampoline at `0xffff_0000`
/// - 32-bit flat protected-mode entry prologue + `code32` at `0xffff_0300`
fn build_pm32_rom(rom_size: usize, code32: &[u8]) -> Vec<u8> {
    assert!(rom_size >= 64 * KB && rom_size % 4096 == 0);
    let mut rom = vec![0x90u8; rom_size];
    let top64 = rom_size - 64 * KB;

    // Reset vector at 0xffff_fff0 (offset 0xfff0 in top 64 KiB):
    // jmp rel16 -> 0x0000 (0xfff0 + 3 + 0x000d = 0x10000 -> wraps to 0x0000)
    rom[top64 + 0xfff0..top64 + 0xfff3].copy_from_slice(&[0xe9, 0x0d, 0x00]);

    // GDT at physical 0xffff_0200 (4 entries = 32 bytes).
    // Set the Accessed bit (0x9b / 0x93) on every descriptor because the GDT
    // resides in a KVM_MEM_READONLY bootrom slot and x86 CPUs otherwise attempt
    // to write back the Accessed bit when loading a segment selector.
    let gdt: [u64; 4] = [
        0x0000_0000_0000_0000, // 0x00: null
        0x00cf_9b00_0000_ffff, // 0x08: 32-bit flat code (Accessed=1)
        0x00cf_9300_0000_ffff, // 0x10: flat data (Accessed=1)
        0x00af_9b00_0000_ffff, // 0x18: 64-bit flat code (Accessed=1)
    ];
    for (idx, desc) in gdt.iter().enumerate() {
        let off = top64 + 0x0200 + idx * 8;
        rom[off..off + 8].copy_from_slice(&desc.to_le_bytes());
    }

    // 6-byte GDTR at physical 0xffff_0220: limit = 31, base = 0xffff_0200
    rom[top64 + 0x0220..top64 + 0x0222].copy_from_slice(&(31u16).to_le_bytes());
    rom[top64 + 0x0222..top64 + 0x0226]
        .copy_from_slice(&(0xffff_0200u32).to_le_bytes());

    // 16-bit real mode trampoline at 0xffff_0000:
    let tramp16: [u8; 25] = [
        0xfa, // cli
        0xfc, // cld
        // o32 lgdt cs:[0x0220] (0x66 loads full 32-bit base 0xffff_0200)
        0x66, 0x2e, 0x0f, 0x01, 0x16, 0x20, 0x02, 0x0f, 0x20,
        0xc0, // mov eax, cr0
        0x0c, 0x01, // or al, 1
        0x0f, 0x22, 0xc0, // mov cr0, eax
        // o32 jmp far 0x0008:0xffff_0300
        0x66, 0xea, 0x00, 0x03, 0xff, 0xff, 0x08, 0x00,
    ];
    rom[top64..top64 + tramp16.len()].copy_from_slice(&tramp16);

    // 32-bit flat protected mode prologue at 0xffff_0300:
    let mut pm32 = Vec::with_capacity(15 + code32.len());
    pm32.extend_from_slice(&[
        0x66, 0xb8, 0x10, 0x00, // mov ax, 0x10
        0x8e, 0xd8, // mov ds, ax
        0x8e, 0xc0, // mov es, ax
        0x8e, 0xd0, // mov ss, ax
        0xbc, 0x00, 0x00, 0x09, 0x00, // mov esp, 0x0009_0000
    ]);
    pm32.extend_from_slice(code32);
    assert!(
        0x0300 + pm32.len() < 0xfff0,
        "32-bit payload exceeds top-64KiB ROM window"
    );
    rom[top64 + 0x0300..top64 + 0x0300 + pm32.len()].copy_from_slice(&pm32);
    rom
}

/// Emit 32-bit/64-bit instructions to write a byte slice to COM1 (`0x3f8`).
fn emit_com1_write(code: &mut Vec<u8>, bytes: &[u8]) {
    code.extend_from_slice(&[0xba, 0xf8, 0x03, 0x00, 0x00]); // mov edx, 0x3f8
    for &b in bytes {
        code.push(0xb0); // mov al, imm8
        code.push(b);
        code.push(0xee); // out dx, al
    }
}

/// Emit an infinite `cli; hlt` parking loop (valid in 32-bit and 64-bit mode).
fn emit_park(code: &mut Vec<u8>) {
    code.extend_from_slice(&[
        0xfa, // cli
        0xf4, // hlt
        0xeb, 0xfc, // jmp -4
    ]);
}

/// Patch a 32-bit relative displacement placeholder at `disp_pos` (the 4-byte
/// operand of a `0f 8x rel32` or `e9 rel32`) to target `target_pos`.
fn patch_rel32(code: &mut [u8], disp_pos: usize, target_pos: usize) {
    let next_ip = (disp_pos + 4) as isize;
    let delta = (target_pos as isize) - next_ip;
    let rel = i32::try_from(delta).expect("rel32 fits in i32");
    code[disp_pos..disp_pos + 4].copy_from_slice(&rel.to_le_bytes());
}

/// ROM 1: 4 MiB ROM that verifies its low signature at GPA `0xffc0_0000`,
/// increments a boot counter persisted in CMOS NVRAM register `0x38`, prints
/// `"ROM4M:OK\nBOOT:<n>\nREADY\n"` to COM1, and parks.
fn build_reboot_4m_rom() -> Vec<u8> {
    let magic = *b"4MRM";
    let mut code = Vec::new();

    // Verify 4 MiB ROM start at GPA 0xffc0_0000 matches b"4MRM".
    code.extend_from_slice(&[
        0xa1, 0x00, 0x00, 0xc0, 0xff, // mov eax, [0xffc0_0000]
        0x3d, magic[0], magic[1], magic[2], magic[3], // cmp eax, "4MRM"
        0x0f, 0x85, 0, 0, 0, 0, // jne bad
    ]);
    let jne_bad = code.len() - 4;
    emit_com1_write(&mut code, b"ROM4M:OK\n");
    code.extend_from_slice(&[0xe9, 0, 0, 0, 0]); // jmp after_check
    let jmp_after = code.len() - 4;

    let bad_pos = code.len();
    patch_rel32(&mut code, jne_bad, bad_pos);
    emit_com1_write(&mut code, b"ROM4M:BAD\n");

    let after_pos = code.len();
    patch_rel32(&mut code, jmp_after, after_pos);

    // Increment persistent CMOS NVRAM byte 0x38.
    code.extend_from_slice(&[
        0xb0, 0x38, // mov al, 0x38
        0xe6, 0x70, // out 0x70, al
        0xe4, 0x71, // in al, 0x71
        0xfe, 0xc0, // inc al
        0x88, 0xc3, // mov bl, al
        0xb0, 0x38, // mov al, 0x38
        0xe6, 0x70, // out 0x70, al
        0x88, 0xd8, // mov al, bl
        0xe6, 0x71, // out 0x71, al
    ]);

    // Print "BOOT:<count>\nREADY\n"
    emit_com1_write(&mut code, b"BOOT:");
    code.extend_from_slice(&[
        0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
        0x88, 0xd8, // mov al, bl
        0x04, b'0', // add al, '0'
        0xee, // out dx, al
    ]);
    emit_com1_write(&mut code, b"\nREADY\n");
    emit_park(&mut code);

    let mut rom = build_pm32_rom(4 * MB, &code);
    rom[0..4].copy_from_slice(&magic);
    rom
}

/// ROM 2: 2 MiB ROM that transitions from reset vector -> 32-bit protected
/// mode -> 64-bit long mode, installs a 64-bit IDT with vector 2 (NMI) handler,
/// prints `"ARMED\n"`, waits for the NMI handler to set `[0x8000] = 1`, and
/// then prints `"NMI-RX\n"` and parks.
fn build_nmi_64bit_rom() -> Vec<u8> {
    // 32-bit stage (at 0xffff_0300): set up 64-bit identity page tables
    // covering 0..2 MiB and 0xffe0_0000..4 GiB, enable PAE + EFER.LME + PG,
    // and far-jump to 64-bit code at 0x18:0xffff_0400.
    let mut stage32 = Vec::new();
    stage32.extend_from_slice(&[
        // Zero 16 KiB at 0x1000..0x5000 (PML4, PDPT, PD_low, PD_high)
        0xbf, 0x00, 0x10, 0x00, 0x00, // mov edi, 0x1000
        0x31, 0xc0, // xor eax, eax
        0xb9, 0x00, 0x10, 0x00, 0x00, // mov ecx, 0x1000 (dwords)
        0xf3, 0xab, // rep stosd
        // PML4[0] = 0x2003 (PDPT @ 0x2000, P|RW)
        0xc7, 0x05, 0x00, 0x10, 0x00, 0x00, 0x03, 0x20, 0x00, 0x00,
        // PDPT[0] = 0x3003 (PD_low @ 0x3000, P|RW)
        0xc7, 0x05, 0x00, 0x20, 0x00, 0x00, 0x03, 0x30, 0x00, 0x00,
        // PDPT[3] = 0x4003 (PD_high @ 0x4000, P|RW) -> 3 GiB..4 GiB
        0xc7, 0x05, 0x18, 0x20, 0x00, 0x00, 0x03, 0x40, 0x00, 0x00,
        // PD_low[0] = 0x0000_0083 (2 MiB identity page at 0..2 MiB)
        0xc7, 0x05, 0x00, 0x30, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00,
        // PD_high[511] = 0xffe0_0083 (2 MiB identity page at 0xffe0_0000..4 GiB)
        0xc7, 0x05, 0xf8, 0x4f, 0x00, 0x00, 0x83, 0x00, 0xe0, 0xff,
        // Enable CR4.PAE
        0x0f, 0x20, 0xe0, // mov eax, cr4
        0x83, 0xc8, 0x20, // or eax, 0x20
        0x0f, 0x22, 0xe0, // mov cr4, eax
        // Load CR3 = 0x1000
        0xb8, 0x00, 0x10, 0x00, 0x00, // mov eax, 0x1000
        0x0f, 0x22, 0xd8, // mov cr3, eax
        // Enable EFER.LME (MSR 0xc000_0080 bit 8)
        0xb9, 0x80, 0x00, 0x00, 0xc0, // mov ecx, 0xc000_0080
        0x0f, 0x32, // rdmsr
        0x0d, 0x00, 0x01, 0x00, 0x00, // or eax, 0x100
        0x0f, 0x30, // wrmsr
        // Enable CR0.PG
        0x0f, 0x20, 0xc0, // mov eax, cr0
        0x0d, 0x00, 0x00, 0x00, 0x80, // or eax, 0x8000_0000
        0x0f, 0x22, 0xc0, // mov cr0, eax
        // Far jump to 64-bit code segment 0x18:0xffff_0400
        0xea, 0x00, 0x04, 0xff, 0xff, 0x18, 0x00,
    ]);

    let mut rom = build_pm32_rom(2 * MB, &stage32);
    let top64 = 2 * MB - 64 * KB;

    // 64-bit long mode code at physical 0xffff_0400:
    let mut code64 = Vec::new();
    code64.extend_from_slice(&[
        // Reload flat data segments and 64-bit stack pointer
        0x66, 0xb8, 0x10, 0x00, // mov ax, 0x10
        0x8e, 0xd8, // mov ds, ax
        0x8e, 0xc0, // mov es, ax
        0x8e, 0xd0, // mov ss, ax
        0xbc, 0x00, 0x00, 0x09, 0x00, // mov esp, 0x0009_0000
        // Zero 4 KiB IDT at 0x5000..0x6000
        0xbf, 0x00, 0x50, 0x00, 0x00, // mov edi, 0x5000
        0x31, 0xc0, // xor eax, eax
        0xb9, 0x00, 0x04, 0x00, 0x00, // mov ecx, 0x400 (dwords)
        0xf3, 0xab, // rep stosd
        // Clear NMI flag byte at [0x8000]
        0xc6, 0x04, 0x25, 0x00, 0x80, 0x00, 0x00, 0x00,
    ]);

    // Install 64-bit IDT entry for vector 2 (NMI) at 0x5020 -> 0x0000_0000_ffff_0500:
    // low qword: offset_lo=0x0500, sel=0x0018, type_attr=0x8e00, offset_mid=0xffff
    let idt_lo: u64 = 0xffff_8e00_0018_0500;
    code64.extend_from_slice(&[0x48, 0xb8]); // mov rax, imm64
    code64.extend_from_slice(&idt_lo.to_le_bytes());
    code64.extend_from_slice(&[
        0x48, 0x89, 0x04, 0x25, 0x20, 0x50, 0x00,
        0x00, // mov [0x5020], rax
        // Write 10-byte IDTR at 0x6000: limit=0x0fff, base=0x5000
        0x66, 0xc7, 0x04, 0x25, 0x00, 0x60, 0x00, 0x00, 0xff, 0x0f, 0x48, 0xc7,
        0x04, 0x25, 0x02, 0x60, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00,
        // lidt [0x6000]
        0x0f, 0x01, 0x1c, 0x25, 0x00, 0x60, 0x00, 0x00,
    ]);

    emit_com1_write(&mut code64, b"ARMED\n");

    // Loop checking [0x8000] != 0, parking in HLT (NMI wakes from HLT even with CLI).
    code64.extend_from_slice(&[
        0x80, 0x3c, 0x25, 0x00, 0x80, 0x00, 0x00,
        0x00, // cmp byte [0x8000], 0
        0x75, 0x03, // jne +3 (.got_nmi)
        0xf4, // hlt
        0xeb, 0xf3, // jmp -13 (.wait)
    ]);

    emit_com1_write(&mut code64, b"NMI-RX\n");
    emit_park(&mut code64);

    assert!(code64.len() <= 0x100, "64-bit code overlaps NMI ISR");
    rom[top64 + 0x0400..top64 + 0x0400 + code64.len()].copy_from_slice(&code64);

    // 64-bit NMI ISR at physical 0xffff_0500: set flag [0x8000] = 1 and iretq.
    let nmi_isr: [u8; 10] = [
        0xc6, 0x04, 0x25, 0x00, 0x80, 0x00, 0x00,
        0x01, // mov byte [0x8000], 1
        0x48, 0xcf, // iretq
    ];
    rom[top64 + 0x0500..top64 + 0x0500 + nmi_isr.len()]
        .copy_from_slice(&nmi_isr);
    rom
}

/// ROM 3: 2 MiB ROM that prints `"WAITING-PWRBTN\n"`, polls PIIX3 PM1a_STS
/// (`0xb000`) bit 8 (`PWRBTN_STS`), prints `"ACPI-OFF\n"`, writes `0x2000`
/// (`SUS_EN`, `SUS_TYP=0`) to PM1a_CNT (`0xb004`), and parks.
fn build_acpi_shutdown_rom() -> Vec<u8> {
    let mut code = Vec::new();
    emit_com1_write(&mut code, b"WAITING-PWRBTN\n");
    code.extend_from_slice(&[
        0xba, 0x00, 0xb0, 0x00, 0x00, // mov edx, 0xb000 (PM1a_STS)
        // .poll:
        0x66, 0xed, // in ax, dx
        0x66, 0xa9, 0x00, 0x01, // test ax, 0x0100 (PWRBTN_STS)
        0x75, 0x04, // jnz +4 (.pwrbtn)
        0xf3, 0x90, // pause
        0xeb, 0xf4, // jmp -12 (.poll)
    ]);
    emit_com1_write(&mut code, b"ACPI-OFF\n");

    // Wait ~55ms using the 3.579545 MHz ACPI PM Timer (port 0xb008) so
    // propolis-server's serial poller (10ms interval) drains "ACPI-OFF\n"
    // from LpcUart before PM1a_CNT triggers immediate VM halt/rundown.
    code.extend_from_slice(&[
        0xba, 0x08, 0xb0, 0x00, 0x00, // mov edx, 0xb008 (PM_TMR)
        0xed, // in eax, dx
        0x89, 0xc3, // mov ebx, eax (start ticks)
    ]);
    let delay_loop = code.len();
    code.extend_from_slice(&[
        0xed, // in eax, dx
        0x29, 0xd8, // sub eax, ebx
        0x3d, 0x00, 0x00, 0x03, 0x00, // cmp eax, 0x30000 (~55ms)
        0x0f, 0x82, 0, 0, 0, 0, // jb delay_loop
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, delay_loop);

    code.extend_from_slice(&[
        0xba, 0x04, 0xb0, 0x00, 0x00, // mov edx, 0xb004 (PM1a_CNT)
        0x66, 0xb8, 0x00, 0x20, // mov ax, 0x2000 (SUS_EN | S5)
        0x66, 0xef, // out dx, ax
    ]);
    emit_park(&mut code);
    build_pm32_rom(2 * MB, &code)
}

/// ROM 4: 2 MiB ROM that initializes 64 distinct 4 KiB pages at
/// `0x10000..0x50000` with head/tail tags and checksums, prints `"DIRTYING\n"`,
/// continuously sweeps across all 64 pages incrementing each page's generation
/// counter and updating checksums until `'!'` arrives on COM1 RX, and then
/// verifies all 64 pages have matching generation counters (>= 2) and intact
/// tags/checksums before printing `"MIG-VERIFIED\n"` (or `"MIG-CORRUPT\n"`).
fn build_dirty_ram_migration_rom() -> Vec<u8> {
    let mut code = Vec::new();

    // Phase 1: Initialize 64 pages at 0x10000..0x50000 with gen = 1.
    code.extend_from_slice(&[
        0x31, 0xc9, // xor ecx, ecx (page index i = 0)
        0xbf, 0x00, 0x00, 0x01, 0x00, // mov edi, 0x10000
    ]);
    let init_loop = code.len();
    code.extend_from_slice(&[
        0xb8, 0x00, 0x00, 0x5a, 0xa5, // mov eax, 0xa55a_0000
        0x09, 0xc8, // or eax, ecx
        0x89, 0x07, // mov [edi], eax (head_tag)
        0xc7, 0x47, 0x04, 0x01, 0x00, 0x00, 0x00, // mov dword [edi+4], 1
        0x83, 0xf0, 0x01, // xor eax, 1
        0x35, 0xa5, 0xa5, 0x5a, 0x5a, // xor eax, 0x5a5a_a5a5
        0x89, 0x47, 0x08, // mov [edi+8], eax (head_csum)
        0xb8, 0x00, 0x00, 0xa5, 0x5a, // mov eax, 0x5aa5_0000
        0x09, 0xc8, // or eax, ecx
        0x89, 0x87, 0xf8, 0x0f, 0x00,
        0x00, // mov [edi+0xff8], eax (tail_tag)
        0x83, 0xf0, 0x01, // xor eax, 1
        0x89, 0x87, 0xfc, 0x0f, 0x00,
        0x00, // mov [edi+0xffc], eax (tail_csum)
        0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, // add edi, 0x1000
        0x41, // inc ecx
        0x83, 0xf9, 0x40, // cmp ecx, 64
        0x0f, 0x85, 0, 0, 0, 0, // jne init_loop
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, init_loop);

    // Phase 2: Announce dirtying loop start.
    emit_com1_write(&mut code, b"DIRTYING\n");

    // Phase 3: Sweep all 64 pages incrementing gen + checksums, checking COM1
    // RX for '!' after each full 64-page sweep.
    let sweep_outer = code.len();
    code.extend_from_slice(&[
        0x31, 0xc9, // xor ecx, ecx
        0xbf, 0x00, 0x00, 0x01, 0x00, // mov edi, 0x10000
    ]);
    let sweep_inner = code.len();
    code.extend_from_slice(&[
        0x8b, 0x5f, 0x04, // mov ebx, [edi+4] (gen)
        0x43, // inc ebx
        0x89, 0x5f, 0x04, // mov [edi+4], ebx
        0x8b, 0x07, // mov eax, [edi] (head_tag)
        0x31, 0xd8, // xor eax, ebx
        0x35, 0xa5, 0xa5, 0x5a, 0x5a, // xor eax, 0x5a5a_a5a5
        0x89, 0x47, 0x08, // mov [edi+8], eax (head_csum)
        0x8b, 0x87, 0xf8, 0x0f, 0x00,
        0x00, // mov eax, [edi+0xff8] (tail_tag)
        0x31, 0xd8, // xor eax, ebx
        0x89, 0x87, 0xfc, 0x0f, 0x00,
        0x00, // mov [edi+0xffc], eax (tail_csum)
        0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, // add edi, 0x1000
        0x41, // inc ecx
        0x83, 0xf9, 0x40, // cmp ecx, 64
        0x0f, 0x85, 0, 0, 0, 0, // jne sweep_inner
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, sweep_inner);

    // Poll COM1 LSR (0x3fd) bit 0 (DR). If set, read byte and break on '!'.
    code.extend_from_slice(&[
        0xba, 0xfd, 0x03, 0x00, 0x00, // mov edx, 0x3fd
        0xec, // in al, dx
        0xa8, 0x01, // test al, 1
        0x0f, 0x84, 0, 0, 0, 0, // jz sweep_outer
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, sweep_outer);

    code.extend_from_slice(&[
        0xba, 0xf8, 0x03, 0x00, 0x00, // mov edx, 0x3f8
        0xec, // in al, dx
        0x3c, b'!', // cmp al, '!'
        0x0f, 0x85, 0, 0, 0, 0, // jne sweep_outer
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, sweep_outer);

    // Phase 4: Verify all 64 pages have gen == [0x10004] >= 2 and valid
    // head/tail tags and checksums.
    let mut corrupt_patches = Vec::new();
    code.extend_from_slice(&[
        0x8b, 0x35, 0x04, 0x00, 0x01, 0x00, // mov esi, [0x10004]
        0x83, 0xfe, 0x02, // cmp esi, 2
        0x0f, 0x82, 0, 0, 0, 0, // jb corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        0x31, 0xc9, // xor ecx, ecx
        0xbf, 0x00, 0x00, 0x01, 0x00, // mov edi, 0x10000
    ]);
    let verify_loop = code.len();
    code.extend_from_slice(&[
        // Verify head_tag == 0xa55a_0000 | i
        0xb8, 0x00, 0x00, 0x5a, 0xa5, // mov eax, 0xa55a_0000
        0x09, 0xc8, // or eax, ecx
        0x39, 0x07, // cmp [edi], eax
        0x0f, 0x85, 0, 0, 0, 0, // jne corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        // Verify gen == esi
        0x39, 0x77, 0x04, // cmp [edi+4], esi
        0x0f, 0x85, 0, 0, 0, 0, // jne corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        // Verify head_csum == head_tag ^ esi ^ 0x5a5a_a5a5
        0x31, 0xf0, // xor eax, esi
        0x35, 0xa5, 0xa5, 0x5a, 0x5a, // xor eax, 0x5a5a_a5a5
        0x39, 0x47, 0x08, // cmp [edi+8], eax
        0x0f, 0x85, 0, 0, 0, 0, // jne corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        // Verify tail_tag == 0x5aa5_0000 | i
        0xb8, 0x00, 0x00, 0xa5, 0x5a, // mov eax, 0x5aa5_0000
        0x09, 0xc8, // or eax, ecx
        0x39, 0x87, 0xf8, 0x0f, 0x00, 0x00, // cmp [edi+0xff8], eax
        0x0f, 0x85, 0, 0, 0, 0, // jne corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        // Verify tail_csum == tail_tag ^ esi
        0x31, 0xf0, // xor eax, esi
        0x39, 0x87, 0xfc, 0x0f, 0x00, 0x00, // cmp [edi+0xffc], eax
        0x0f, 0x85, 0, 0, 0, 0, // jne corrupt
    ]);
    corrupt_patches.push(code.len() - 4);

    code.extend_from_slice(&[
        0x81, 0xc7, 0x00, 0x10, 0x00, 0x00, // add edi, 0x1000
        0x41, // inc ecx
        0x83, 0xf9, 0x40, // cmp ecx, 64
        0x0f, 0x85, 0, 0, 0, 0, // jne verify_loop
    ]);
    let disp = code.len() - 4;
    patch_rel32(&mut code, disp, verify_loop);

    emit_com1_write(&mut code, b"MIG-VERIFIED\n");
    emit_park(&mut code);

    let corrupt_pos = code.len();
    for pos in corrupt_patches {
        patch_rel32(&mut code, pos, corrupt_pos);
    }
    emit_com1_write(&mut code, b"MIG-CORRUPT\n");
    emit_park(&mut code);

    build_pm32_rom(2 * MB, &code)
}

// ============================================================================
// Conformance Tests
// ============================================================================

/// Test 1: Full `propolis-server` state machine lifecycle, 4 MiB OVMF-sized
/// bootrom support, reboot with persistent CMOS NVRAM boot counter, idempotent
/// `Run`, invalid transition rejection, and post-`Destroy` rejection.
#[tokio::test]
async fn server_state_machine_and_reboot_and_4m_rom() {
    if !have_kvm() {
        eprintln!("skipping test: /dev/kvm unavailable");
        return;
    }

    let rom = build_reboot_4m_rom();
    assert_eq!(rom.len(), 4 * MB);
    let mut server = TestServer::start("state-reboot-4m", &rom).await;
    let client = server.client().clone();

    // Before creating an instance, GET /instance must fail with 4xx.
    let pre_get = client.instance_get_raw().await;
    assert!(
        pre_get.status().is_client_error(),
        "expected 4xx before instance creation, got {}",
        pre_get.status()
    );

    // Create instance (2 vCPUs, 128 MiB RAM) with the 4 MiB ROM.
    let props = default_properties("state-reboot-4m");
    let ensure_req = ensure_spec_request(props.clone(), 2, 128);
    let resp = client.instance_ensure(&ensure_req).await;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "PUT /instance failed ({status}): {body}\n{}",
        server.read_logs()
    );

    // Initial state must be Creating.
    let mon0 =
        client.instance_state_monitor(0).await.expect("initial state monitor");
    assert_eq!(mon0.state, InstanceState::Creating);

    // Creating a second instance while one exists must be rejected with 4xx.
    let dup_req = ensure_spec_request(default_properties("duplicate"), 2, 128);
    let dup_resp = client.instance_ensure(&dup_req).await;
    assert!(
        dup_resp.status().is_client_error(),
        "expected 4xx for duplicate PUT /instance, got {}",
        dup_resp.status()
    );

    // Spawn a state-monitor watcher before requesting Run so we observe the
    // Creating -> Starting -> Running transition sequence.
    let mon_client = client.clone();
    let start_gen = mon0.gen;
    let monitor_task = tokio::spawn(async move {
        let mut observed = vec![mon0.state];
        let mut next_gen = start_gen + 1;
        while let Ok(update) = mon_client.instance_state_monitor(next_gen).await
        {
            observed.push(update.state);
            next_gen = update.gen + 1;
            if update.state == InstanceState::Running {
                break;
            }
        }
        observed
    });

    // Give the monitor HTTP request a moment to attach before issuing Run.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let run_resp = client.instance_state_put(InstanceStateRequested::Run).await;
    assert_eq!(
        run_resp.status(),
        StatusCode::NO_CONTENT,
        "PUT /instance/state Run failed\n{}",
        server.read_logs()
    );

    let observed_states =
        tokio::time::timeout(Duration::from_secs(15), monitor_task)
            .await
            .expect("monitor task did not time out")
            .expect("monitor task did not panic");
    assert_eq!(observed_states.first(), Some(&InstanceState::Creating));
    assert_eq!(observed_states.last(), Some(&InstanceState::Running));
    for &s in &observed_states {
        assert!(
            matches!(
                s,
                InstanceState::Creating
                    | InstanceState::Starting
                    | InstanceState::Running
            ),
            "unexpected intermediate state during startup: {observed_states:?}"
        );
    }

    // Verify the 4 MiB ROM booted and read its low-end signature at 0xffc0_0000.
    let serial1 = client
        .wait_for_serial_contains(
            "ROM4M:OK\nBOOT:1\nREADY\n",
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;
    assert!(
        !serial1.contains("ROM4M:BAD"),
        "4 MiB ROM start signature mismatch: {serial1:?}"
    );

    // Idempotent Run while already Running must succeed and stay Running.
    let idem_run = client.instance_state_put(InstanceStateRequested::Run).await;
    assert_eq!(
        idem_run.status(),
        StatusCode::NO_CONTENT,
        "idempotent Run while Running failed"
    );
    assert_eq!(
        client.instance_get().await.instance.state,
        InstanceState::Running
    );

    // Trigger Reboot and verify guest boots a second time with CMOS counter = 2.
    let reboot_resp =
        client.instance_state_put(InstanceStateRequested::Reboot).await;
    assert_eq!(
        reboot_resp.status(),
        StatusCode::NO_CONTENT,
        "PUT /instance/state Reboot failed\n{}",
        server.read_logs()
    );

    let serial2 = client
        .wait_for_serial_contains(
            "ROM4M:OK\nBOOT:2\nREADY\n",
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;
    assert!(
        serial2.contains("BOOT:1\nREADY\n")
            && serial2.contains("BOOT:2\nREADY\n"),
        "expected both first and second boots in serial history: {serial2:?}"
    );
    client
        .wait_for_state(InstanceState::Running, Duration::from_secs(10), || {
            server.read_logs()
        })
        .await;

    // Trigger Stop and verify clean transition to Destroyed.
    let stop_resp =
        client.instance_state_put(InstanceStateRequested::Stop).await;
    assert_eq!(stop_resp.status(), StatusCode::NO_CONTENT);
    client
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;

    // Subsequent Run after Destroyed must be rejected with 4xx.
    let post_stop_run =
        client.instance_state_put(InstanceStateRequested::Run).await;
    assert!(
        post_stop_run.status().is_client_error(),
        "expected 4xx for Run after Destroyed, got {}",
        post_stop_run.status()
    );

    server.assert_alive();
}

/// Test 2: Inject an NMI via `POST /instance/nmi` into a 64-bit long-mode KVM
/// guest and verify the guest's IDT vector 2 handler executes and reports
/// `"NMI-RX\n"` over COM1.
#[tokio::test]
async fn server_inject_nmi_reaches_kvm_guest() {
    if !have_kvm() {
        eprintln!("skipping test: /dev/kvm unavailable");
        return;
    }

    let rom = build_nmi_64bit_rom();
    let mut server = TestServer::start("inject-nmi", &rom).await;
    let client = server.client().clone();

    let props = default_properties("nmi-64bit");
    let resp =
        client.instance_ensure(&ensure_spec_request(props, 2, 128)).await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "PUT /instance failed\n{}",
        server.read_logs()
    );
    assert_eq!(
        client.instance_state_put(InstanceStateRequested::Run).await.status(),
        StatusCode::NO_CONTENT
    );

    let armed = client
        .wait_for_serial_contains("ARMED\n", Duration::from_secs(15), || {
            server.read_logs()
        })
        .await;
    assert!(
        !armed.contains("NMI-RX"),
        "unexpected NMI before injection: {armed:?}"
    );

    // Issue NMI via the Dropshot API endpoint.
    let nmi_resp = client
        .instance_issue_nmi(Duration::from_secs(10))
        .await
        .unwrap_or_else(|e| {
            panic!(
                "POST /instance/nmi failed or deadlocked: {e}\n{}",
                server.read_logs()
            )
        });
    assert_eq!(
        nmi_resp.status(),
        StatusCode::NO_CONTENT,
        "POST /instance/nmi failed\n{}",
        server.read_logs()
    );

    client
        .wait_for_serial_contains("NMI-RX\n", Duration::from_secs(15), || {
            server.read_logs()
        })
        .await;

    assert_eq!(
        client.instance_state_put(InstanceStateRequested::Stop).await.status(),
        StatusCode::NO_CONTENT
    );
    client
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;
    server.assert_alive();
}

/// Test 3: ACPI graceful shutdown (`InstanceStateRequested::AcpiStop`) sets
/// PIIX3 PM1a_STS `PWRBTN_STS` (bit 8 at `0xb000`); the guest observes it,
/// prints `"ACPI-OFF\n"`, writes `0x2000` to PM1a_CNT (`0xb004`), and the
/// server transitions cleanly to `Destroyed`.
#[tokio::test]
async fn server_acpi_graceful_shutdown() {
    if !have_kvm() {
        eprintln!("skipping test: /dev/kvm unavailable");
        return;
    }

    let rom = build_acpi_shutdown_rom();
    let mut server = TestServer::start("acpi-shutdown", &rom).await;
    let client = server.client().clone();

    let props = default_properties("acpi-graceful");
    let resp =
        client.instance_ensure(&ensure_spec_request(props, 2, 128)).await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "PUT /instance failed\n{}",
        server.read_logs()
    );
    assert_eq!(
        client.instance_state_put(InstanceStateRequested::Run).await.status(),
        StatusCode::NO_CONTENT
    );

    client
        .wait_for_serial_contains(
            "WAITING-PWRBTN\n",
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;

    // Attach a WebSocket serial stream before triggering AcpiStop so we
    // capture `"ACPI-OFF\n"` race-free even if the VM finishes rundown
    // immediately after writing PM1a_CNT.
    let mut serial_ws = client.connect_serial_ws("?from_start=0").await;
    let reader_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(frame) = serial_ws.next().await {
            match frame {
                Ok(WsMessage::Binary(data)) => {
                    buf.extend_from_slice(&data);
                    if String::from_utf8_lossy(&buf).contains("ACPI-OFF\n") {
                        break;
                    }
                }
                Ok(WsMessage::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    // Request ACPI graceful shutdown with a generous fallback timeout so we
    // know the shutdown was guest-driven rather than forced by timeout.
    let start = Instant::now();
    let acpi_resp = client
        .instance_state_put(InstanceStateRequested::AcpiStop {
            timeout_secs: 30,
        })
        .await;
    assert_eq!(
        acpi_resp.status(),
        StatusCode::NO_CONTENT,
        "PUT /instance/state AcpiStop failed\n{}",
        server.read_logs()
    );

    client
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || server.read_logs(),
        )
        .await;
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "ACPI shutdown took too long ({:?}), likely fell back to timeout",
        start.elapsed()
    );

    let captured = tokio::time::timeout(Duration::from_secs(5), reader_task)
        .await
        .expect("serial reader did not time out")
        .expect("serial reader did not panic");
    assert!(
        captured.contains("WAITING-PWRBTN\n")
            && captured.contains("ACPI-OFF\n"),
        "expected guest ACPI-OFF output on serial console, got: {captured:?}\n{}",
        server.read_logs()
    );
    server.assert_alive();
}

/// Helper: execute a live migration from `src` to `dst` and wait for both sides
/// to reach `MigrationState::Finish`, `dst` -> `Running`, `src` -> `Destroyed`.
async fn run_live_migration(
    src: &TestServer,
    dst: &TestServer,
    properties: InstanceProperties,
) {
    let migration_id = Uuid::new_v4();
    let req = InstanceEnsureRequest {
        properties,
        init: InstanceInitializationMethod::MigrationTarget {
            migration_id,
            src_addr: src.addr(),
            replace_components: BTreeMap::new(),
        },
    };

    let resp = dst.client().instance_ensure(&req).await;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "MigrationTarget PUT /instance failed ({status}): {body}\nSRC:\n{}\nDST:\n{}",
        src.read_logs(),
        dst.read_logs()
    );

    // Wait for migration_in on dst and migration_out on src to both reach Finish.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let src_mig = src.client().instance_migrate_status().await;
        let dst_mig = dst.client().instance_migrate_status().await;

        let src_state = src_mig.migration_out.as_ref().map(|m| m.state);
        let dst_state = dst_mig.migration_in.as_ref().map(|m| m.state);

        assert_ne!(
            src_state,
            Some(MigrationState::Error),
            "source migration entered Error: {src_mig:?}\nSRC:\n{}\nDST:\n{}",
            src.read_logs(),
            dst.read_logs()
        );
        assert_ne!(
            dst_state,
            Some(MigrationState::Error),
            "destination migration entered Error: {dst_mig:?}\nSRC:\n{}\nDST:\n{}",
            src.read_logs(),
            dst.read_logs()
        );

        if src_state == Some(MigrationState::Finish)
            && dst_state == Some(MigrationState::Finish)
        {
            assert_eq!(
                src_mig.migration_out.as_ref().map(|m| m.id),
                Some(migration_id)
            );
            assert_eq!(
                dst_mig.migration_in.as_ref().map(|m| m.id),
                Some(migration_id)
            );
            break;
        }

        assert!(
            Instant::now() < deadline,
            "timed out waiting for migration Finish (src={src_mig:?}, dst={dst_mig:?})\nSRC:\n{}\nDST:\n{}",
            src.read_logs(),
            dst.read_logs()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    dst.client()
        .wait_for_state(InstanceState::Running, Duration::from_secs(15), || {
            format!("SRC:\n{}\nDST:\n{}", src.read_logs(), dst.read_logs())
        })
        .await;
    src.client()
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || format!("SRC:\n{}\nDST:\n{}", src.read_logs(), dst.read_logs()),
        )
        .await;
}

/// Helper: send `'!'` over WebSocket `/instance/serial` to stop the dirtying
/// guest and verify `"MIG-VERIFIED\n"` appears without `"MIG-CORRUPT"`.
async fn verify_dirty_guest_after_migration(
    dst: &TestServer,
    other_logs: impl Fn() -> String,
) {
    let mut ws = dst.client().connect_serial_ws("").await;
    ws.send(WsMessage::Binary(b"!".to_vec()))
        .await
        .expect("send '!' over /instance/serial websocket");
    let _ = ws.close(None).await;

    let serial = dst
        .client()
        .wait_for_serial_contains(
            "MIG-VERIFIED\n",
            Duration::from_secs(15),
            || format!("DST:\n{}\nOTHER:\n{}", dst.read_logs(), other_logs()),
        )
        .await;
    assert!(
        !serial.contains("MIG-CORRUPT"),
        "guest detected RAM corruption after migration: {serial:?}\nDST:\n{}",
        dst.read_logs()
    );
}

/// Test 4: Full live migration between two `propolis-server` processes while
/// the guest continuously dirties 64 distinct 4 KiB pages (`0x10000..0x50000`)
/// with per-page generation counters and checksums.
#[tokio::test]
async fn server_live_migration_under_heavy_dirty_ram_load() {
    if !have_kvm() {
        eprintln!("skipping test: /dev/kvm unavailable");
        return;
    }

    let rom = build_dirty_ram_migration_rom();
    let mut server1 = TestServer::start("mig-src", &rom).await;
    let mut server2 = TestServer::start("mig-dst", &rom).await;

    let props = default_properties("live-mig-dirty");
    let resp = server1
        .client()
        .instance_ensure(&ensure_spec_request(props.clone(), 2, 128))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "PUT /instance on server1 failed\n{}",
        server1.read_logs()
    );
    assert_eq!(
        server1
            .client()
            .instance_state_put(InstanceStateRequested::Run)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    server1
        .client()
        .wait_for_serial_contains("DIRTYING\n", Duration::from_secs(15), || {
            server1.read_logs()
        })
        .await;

    // Let the guest run many dirtying sweeps across all 64 pages before
    // initiating live migration.
    tokio::time::sleep(Duration::from_millis(150)).await;

    run_live_migration(&server1, &server2, props).await;
    verify_dirty_guest_after_migration(&server2, || server1.read_logs()).await;

    assert_eq!(
        server2
            .client()
            .instance_state_put(InstanceStateRequested::Stop)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    server2
        .client()
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || server2.read_logs(),
        )
        .await;
    server1.assert_alive();
    server2.assert_alive();
}

/// Connects to `src_addr`'s internal migration WebSocket endpoint, completes
/// `Sync` and `MemQuery` in `RamPushPrePause` (forcing the source to harvest
/// KVM dirty-page logs), and then abruptly closes the connection so the source
/// must execute its failure-recovery + `set_dirty_pages` re-dirtying path.
async fn abort_migration_mid_ram_push(
    src_addr: SocketAddr,
    migration_id: Uuid,
) {
    let url = format!("ws://{src_addr}/instance/migrate/{migration_id}/start");
    let mut req = url.into_client_request().expect("build migrate ws req");
    req.headers_mut().insert(
        omicron_common::api::VERSION_HEADER,
        HeaderValue::from_str(
            &propolis_server_api::VERSION_INITIAL.to_string(),
        )
        .expect("valid version header"),
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("connect to source migrate websocket");

    // 1. Protocol negotiation: offer RonV0 and read selected protocol.
    ws.send(WsMessage::Text("propolis-migrate-ron/0".to_string()))
        .await
        .expect("send protocol offer");
    let selected = ws
        .next()
        .await
        .expect("source closed before protocol reply")
        .expect("read protocol reply");
    assert_eq!(selected, WsMessage::Text("propolis-migrate-ron/0".to_string()));

    // 2. Sync phase: receive Preamble (MessageType::Serialized = 2) and send
    //    Okay (MessageType::Okay = 0).
    let preamble = ws
        .next()
        .await
        .expect("source closed before preamble")
        .expect("read preamble");
    match preamble {
        WsMessage::Binary(ref bytes) if bytes.last() == Some(&2u8) => {}
        other => panic!("expected Serialized preamble frame, got {other:?}"),
    }
    ws.send(WsMessage::Binary(vec![0u8])).await.expect("send Okay");

    // 3. RamPushPrePause: send MemQuery(0, u64::MAX) (MessageType::MemQuery = 5)
    //    and wait until source sends MemEnd (MessageType::MemEnd = 7), proving
    //    the source has executed track_dirty_pages on KVM.
    let mut query = Vec::with_capacity(17);
    query.extend_from_slice(&0u64.to_le_bytes());
    query.extend_from_slice(&u64::MAX.to_le_bytes());
    query.push(5u8);
    ws.send(WsMessage::Binary(query)).await.expect("send MemQuery");

    let mut saw_offer = false;
    loop {
        let frame = ws
            .next()
            .await
            .expect("source closed before MemEnd")
            .expect("read ram offer frame");
        match frame {
            WsMessage::Binary(bytes) => match bytes.last().copied() {
                Some(6u8) => saw_offer = true, // MemOffer
                Some(7u8) => break,            // MemEnd
                other => {
                    panic!("unexpected migration frame tag during RamPush: {other:?}")
                }
            },
            other => panic!("unexpected non-binary frame: {other:?}"),
        }
    }
    assert!(
        saw_offer,
        "expected at least one MemOffer from dirtying guest during RamPushPrePause"
    );

    // 4. Abruptly abort the WebSocket mid-transfer without sending MemDone.
    let _ = ws.close(None).await;
    drop(ws);
}

/// Test 5: Live migration failure recovery and retry.
///
/// Exercises:
/// 1. A destination server failing during `Sync` due to an incompatible
///    `replace_components` specification.
/// 2. A migration aborting mid-`RamPushPrePause` after KVM dirty bits have
///    been harvested, verifying the source re-dirties pages and remains
///    healthy in `Running`.
/// 3. A subsequent live migration from the same source to a healthy target
///    succeeding end-to-end with verified guest RAM (`"MIG-VERIFIED\n"`).
#[tokio::test]
async fn server_live_migration_failure_recovery_and_retry() {
    if !have_kvm() {
        eprintln!("skipping test: /dev/kvm unavailable");
        return;
    }

    let rom = build_dirty_ram_migration_rom();
    let mut server1 = TestServer::start("mig-recover-src", &rom).await;
    let bad_dest = TestServer::start("mig-recover-bad-dst", &rom).await;
    let mut server2 = TestServer::start("mig-recover-good-dst", &rom).await;

    let props = default_properties("live-mig-recovery");
    let resp = server1
        .client()
        .instance_ensure(&ensure_spec_request(props.clone(), 2, 128))
        .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "PUT /instance on server1 failed\n{}",
        server1.read_logs()
    );
    assert_eq!(
        server1
            .client()
            .instance_state_put(InstanceStateRequested::Run)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    server1
        .client()
        .wait_for_serial_contains("DIRTYING\n", Duration::from_secs(15), || {
            server1.read_logs()
        })
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Failure attempt #1: destination requests an incompatible component
    // replacement, causing Sync to fail with InstanceSpecsIncompatible.
    let bad_mig_id_1 = Uuid::new_v4();
    let mut bad_replace = BTreeMap::new();
    bad_replace.insert(
        SpecKey::Name("nonexistent-vnic".to_string()),
        ReplacementComponent::VirtioNetworkBackend(VirtioNetworkBackend {
            vnic_name: "bogus0".to_string(),
        }),
    );
    let bad_req = InstanceEnsureRequest {
        properties: props.clone(),
        init: InstanceInitializationMethod::MigrationTarget {
            migration_id: bad_mig_id_1,
            src_addr: server1.addr(),
            replace_components: bad_replace,
        },
    };
    let bad_resp = bad_dest.client().instance_ensure(&bad_req).await;
    assert!(
        bad_resp.status().is_server_error()
            || bad_resp.status().is_client_error(),
        "expected incompatible MigrationTarget to fail, got {}",
        bad_resp.status()
    );

    // Wait for server1 to record migration_out == Error and stay Running.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mig = server1.client().instance_migrate_status().await;
        if mig.migration_out.as_ref().map(|m| (m.id, m.state))
            == Some((bad_mig_id_1, MigrationState::Error))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for server1 migration_out Error after Sync failure: {mig:?}\n{}",
            server1.read_logs()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    server1.assert_alive();
    assert_eq!(
        server1.client().instance_get().await.instance.state,
        InstanceState::Running
    );

    // Failure attempt #2: abort mid-RamPushPrePause after KVM dirty-page
    // harvesting so server1 exercises its re-dirtying recovery path.
    let bad_mig_id_2 = Uuid::new_v4();
    abort_migration_mid_ram_push(server1.addr(), bad_mig_id_2).await;

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mig = server1.client().instance_migrate_status().await;
        if mig.migration_out.as_ref().map(|m| (m.id, m.state))
            == Some((bad_mig_id_2, MigrationState::Error))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for server1 migration_out Error after mid-RAM abort: {mig:?}\n{}",
            server1.read_logs()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    server1.assert_alive();
    assert_eq!(
        server1.client().instance_get().await.instance.state,
        InstanceState::Running
    );

    // Also verify a MigrationTarget pointing to an unreachable source fails
    // cleanly without hanging.
    let unreachable_addr = alloc_localhost_addr();
    let unreachable_req = InstanceEnsureRequest {
        properties: default_properties("unreachable-src"),
        init: InstanceInitializationMethod::MigrationTarget {
            migration_id: Uuid::new_v4(),
            src_addr: unreachable_addr,
            replace_components: BTreeMap::new(),
        },
    };
    let unreachable_resp =
        bad_dest.client().instance_ensure(&unreachable_req).await;
    assert!(
        unreachable_resp.status().is_server_error()
            || unreachable_resp.status().is_client_error(),
        "expected MigrationTarget to unreachable source to fail, got {}",
        unreachable_resp.status()
    );

    // Allow the guest on server1 to continue dirtying pages cleanly, then
    // perform a healthy live migration to server2 and verify all 64 pages.
    tokio::time::sleep(Duration::from_millis(100)).await;
    run_live_migration(&server1, &server2, props).await;
    verify_dirty_guest_after_migration(&server2, || server1.read_logs()).await;

    assert_eq!(
        server2
            .client()
            .instance_state_put(InstanceStateRequested::Stop)
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    server2
        .client()
        .wait_for_state(
            InstanceState::Destroyed,
            Duration::from_secs(15),
            || server2.read_logs(),
        )
        .await;
    server1.assert_alive();
    server2.assert_alive();
}
