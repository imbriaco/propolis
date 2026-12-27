// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Userspace chipset devices required on Linux/KVM (where bhyve emulates them
//! in-kernel) plus KVM <-> Propolis migration state conversions for in-kernel
//! PIC, IOAPIC, PIT, and LAPIC.

use std::time::{Duration, Instant};

use crate::common::{RWOp, ReadOp, WriteOp};
use crate::hw::bhyve::{atpic, atpit, hpet, ioapic, pmtimer, rtc};
use crate::vcpu::migrate::{LapicPageV1, LapicV1};

pub const PORT_RTC_ADDR: u16 = 0x70;
pub const LEN_RTC: u16 = 2;

pub const HPET_MMIO_BASE: usize = 0xfed0_0000;
pub const HPET_MMIO_LEN: usize = 0x400;

/// ACPI PM timer frequency: 3.579545 MHz.
const PM_TMR_FREQ: u128 = 3_579_545;
const NS_PER_SEC: u128 = 1_000_000_000;

/// HPET tick frequency: 10 MHz (period = 100_000_000 fs = 100 ns).
const HPET_FREQ_HZ: u64 = 10_000_000;
const HPET_PERIOD_FS: u64 = 100_000_000;
const HPET_NUM_TIMERS: usize = 8;

/// Monotonic host timestamp in nanoseconds (matching `CLOCK_MONOTONIC`).
pub(crate) fn host_monotonic_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec.saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec)
}

/// Host wall-clock time (`CLOCK_REALTIME`) as `(sec, nsec)`.
pub(crate) fn host_realtime() -> (u64, u64) {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
    }
    (ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u64)
}

// ============================================================================
// MC146818 CMOS / Real-Time Clock (ports 0x70 / 0x71)
// ============================================================================

const RTC_SEC: u8 = 0x00;
const RTC_MIN: u8 = 0x02;
const RTC_HRS: u8 = 0x04;
const RTC_DOW: u8 = 0x06;
const RTC_DOM: u8 = 0x07;
const RTC_MON: u8 = 0x08;
const RTC_YR: u8 = 0x09;
const RTC_STATUSA: u8 = 0x0a;
const RTC_STATUSB: u8 = 0x0b;
const RTC_STATUSC: u8 = 0x0c;
const RTC_STATUSD: u8 = 0x0d;
const RTC_CENTURY: u8 = 0x32;

const RTCSB_24HR: u8 = 0x02;
const RTCSB_DM_BINARY: u8 = 0x04;
const RTCSD_VRT: u8 = 0x80;

pub(crate) struct KvmRtc {
    /// Base wall-clock seconds at `set_instant` (or paused elapsed time).
    base_clock_sec: i64,
    base_instant: Instant,
    paused_at: Option<Instant>,
    last_period: i64,
    cmos: [u8; 128],
    addr: u8,
}

impl KvmRtc {
    pub(crate) fn new() -> Self {
        let mut cmos = [0u8; 128];
        // Divider = 32.768 kHz (0x20), rate = 1024 Hz (0x06)
        cmos[RTC_STATUSA as usize] = 0x26;
        // 24-hour mode, BCD
        cmos[RTC_STATUSB as usize] = RTCSB_24HR;
        // Valid RAM & Time
        cmos[RTC_STATUSD as usize] = RTCSD_VRT;

        let (now_sec, _) = host_realtime();
        Self {
            base_clock_sec: now_sec as i64,
            base_instant: Instant::now(),
            paused_at: None,
            last_period: 0,
            cmos,
            addr: 0,
        }
    }

    pub(crate) fn set_time(&mut self, time: Duration) {
        self.base_clock_sec = time.as_secs() as i64;
        self.base_instant = Instant::now();
        if self.paused_at.is_some() {
            self.paused_at = Some(self.base_instant);
        }
    }

    pub(crate) fn pause(&mut self) {
        if self.paused_at.is_none() {
            self.paused_at = Some(Instant::now());
        }
    }

    pub(crate) fn resume(&mut self) {
        if let Some(paused) = self.paused_at.take() {
            let paused_dur = paused.elapsed();
            self.base_instant += paused_dur;
        }
    }

    /// Write raw CMOS NVRAM byte (used by `VmmHdl::rtc_write`).
    pub(crate) fn write_cmos(&mut self, offset: u8, value: u8) {
        let idx = (offset & 0x7f) as usize;
        self.cmos[idx] = value;
    }

    /// Read raw CMOS NVRAM byte (used by `VmmHdl::rtc_read`).
    pub(crate) fn read_cmos(&mut self, offset: u8) -> u8 {
        self.read_reg(offset & 0x7f)
    }

    fn current_unix_secs(&self) -> i64 {
        let ref_now = self.paused_at.unwrap_or_else(Instant::now);
        let elapsed = ref_now
            .saturating_duration_since(self.base_instant)
            .as_secs() as i64;
        self.base_clock_sec.saturating_add(elapsed)
    }

    fn encode_time_val(&self, val: u8) -> u8 {
        if self.cmos[RTC_STATUSB as usize] & RTCSB_DM_BINARY != 0 {
            val
        } else {
            ((val / 10) << 4) | (val % 10)
        }
    }

    fn read_reg(&mut self, reg: u8) -> u8 {
        match reg {
            RTC_SEC | RTC_MIN | RTC_HRS | RTC_DOW | RTC_DOM | RTC_MON
            | RTC_YR | RTC_CENTURY => {
                let secs = self.current_unix_secs() as libc::time_t;
                let mut tm: libc::tm = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::gmtime_r(&secs, &mut tm);
                }
                match reg {
                    RTC_SEC => {
                        self.encode_time_val(tm.tm_sec.clamp(0, 59) as u8)
                    }
                    RTC_MIN => {
                        self.encode_time_val(tm.tm_min.clamp(0, 59) as u8)
                    }
                    RTC_HRS => {
                        let hr24 = tm.tm_hour.clamp(0, 23) as u8;
                        if self.cmos[RTC_STATUSB as usize] & RTCSB_24HR != 0 {
                            self.encode_time_val(hr24)
                        } else {
                            let pm = hr24 >= 12;
                            let hr12 = match hr24 % 12 {
                                0 => 12,
                                h => h,
                            };
                            self.encode_time_val(hr12)
                                | if pm { 0x80 } else { 0 }
                        }
                    }
                    // MC146818 weekday: 1 = Sunday .. 7 = Saturday
                    RTC_DOW => self.encode_time_val((tm.tm_wday + 1) as u8),
                    RTC_DOM => self.encode_time_val(tm.tm_mday as u8),
                    RTC_MON => self.encode_time_val((tm.tm_mon + 1) as u8),
                    RTC_YR => {
                        let year = tm.tm_year + 1900;
                        self.encode_time_val((year % 100) as u8)
                    }
                    RTC_CENTURY => {
                        let year = tm.tm_year + 1900;
                        self.encode_time_val((year / 100) as u8)
                    }
                    _ => unreachable!(),
                }
            }
            // Clear UIP (bit 7) so guests never spin waiting for an update.
            RTC_STATUSA => self.cmos[RTC_STATUSA as usize] & 0x7f,
            RTC_STATUSB => self.cmos[RTC_STATUSB as usize],
            RTC_STATUSC => {
                let val = self.cmos[RTC_STATUSC as usize];
                self.cmos[RTC_STATUSC as usize] = 0;
                val
            }
            RTC_STATUSD => RTCSD_VRT,
            other => self.cmos[(other & 0x7f) as usize],
        }
    }

    pub(crate) fn pio_rw(&mut self, _port: u16, rwo: RWOp) {
        match rwo.offset() {
            // Port 0x70: CMOS index register (bit 7 is NMI disable)
            0 => match rwo {
                RWOp::Read(ro) => {
                    ro.write_u8(0xff);
                }
                RWOp::Write(wo) => {
                    self.addr = wo.read_u8() & 0x7f;
                }
            },
            // Port 0x71: CMOS data register
            1 => match rwo {
                RWOp::Read(ro) => {
                    let val = self.read_reg(self.addr);
                    ro.write_u8(val);
                }
                RWOp::Write(wo) => {
                    let val = wo.read_u8();
                    let reg = self.addr;
                    match reg {
                        RTC_STATUSC | RTC_STATUSD => {
                            // Read-only status registers
                        }
                        RTC_STATUSA => {
                            self.cmos[RTC_STATUSA as usize] = val & 0x7f;
                        }
                        _ => {
                            self.cmos[reg as usize] = val;
                        }
                    }
                }
            },
            _ => {}
        }
    }

    pub(crate) fn export(&self) -> rtc::migrate::BhyveRtcV2 {
        rtc::migrate::BhyveRtcV2 {
            base_clock: self.current_unix_secs(),
            last_period: self.last_period,
            cmos: self.cmos,
            addr: self.addr,
        }
    }

    pub(crate) fn import(&mut self, state: rtc::migrate::BhyveRtcV2) {
        self.base_clock_sec = state.base_clock;
        self.base_instant = Instant::now();
        if self.paused_at.is_some() {
            self.paused_at = Some(self.base_instant);
        }
        self.last_period = state.last_period;
        self.cmos = state.cmos;
        self.addr = state.addr & 0x7f;
    }
}

// ============================================================================
// ACPI PM Timer (3.579545 MHz, 32-bit counter)
// ============================================================================

pub(crate) struct KvmPmTimer {
    /// Start timestamp in host monotonic ns (matches `PmTimerV1::start_time`).
    start_time_ns: i64,
    paused_at_ns: Option<i64>,
    ioport: Option<u16>,
}

impl KvmPmTimer {
    pub(crate) fn new() -> Self {
        Self {
            start_time_ns: host_monotonic_ns(),
            paused_at_ns: None,
            ioport: None,
        }
    }

    pub(crate) fn locate(&mut self, port: u16) {
        self.ioport = Some(port);
    }

    pub(crate) fn reset(&mut self) {
        self.start_time_ns = host_monotonic_ns();
        if self.paused_at_ns.is_some() {
            self.paused_at_ns = Some(self.start_time_ns);
        }
    }

    pub(crate) fn pause(&mut self) {
        if self.paused_at_ns.is_none() {
            self.paused_at_ns = Some(host_monotonic_ns());
        }
    }

    pub(crate) fn resume(&mut self) {
        if let Some(paused) = self.paused_at_ns.take() {
            let now = host_monotonic_ns();
            let paused_delta = now.saturating_sub(paused);
            self.start_time_ns =
                self.start_time_ns.saturating_add(paused_delta);
        }
    }

    pub(crate) fn read_u32(&self) -> u32 {
        let now = self.paused_at_ns.unwrap_or_else(host_monotonic_ns);
        let elapsed_ns = now.saturating_sub(self.start_time_ns).max(0) as u128;
        ((elapsed_ns * PM_TMR_FREQ) / NS_PER_SEC) as u32
    }

    pub(crate) fn export(
        &self,
        boot_hrtime: i64,
    ) -> pmtimer::migrate::PmTimerV1 {
        pmtimer::migrate::PmTimerV1 {
            start_time: self.start_time_ns.saturating_sub(boot_hrtime),
        }
    }

    pub(crate) fn import(
        &mut self,
        state: pmtimer::migrate::PmTimerV1,
        boot_hrtime: i64,
    ) {
        self.start_time_ns = state.start_time.saturating_add(boot_hrtime);
    }
}

// ============================================================================
// High Precision Event Timer (HPET at MMIO 0xfed0_0000)
// ============================================================================

const HPET_REG_CAP_ID: usize = 0x000;
const HPET_REG_CONFIG: usize = 0x010;
const HPET_REG_ISR: usize = 0x020;
const HPET_REG_COUNTER: usize = 0x0f0;
const HPET_REG_TIMERS_START: usize = 0x100;
const HPET_TIMER_STRIDE: usize = 0x20;

const HPET_CFG_ENABLE: u64 = 1 << 0;
const HPET_CFG_LEGACY: u64 = 1 << 1;

#[derive(Copy, Clone, Default)]
struct HpetTimer {
    config: u64,
    msi: u64,
    comp_val: u64,
    comp_rate: u32,
    time_target: i64,
}

pub(crate) struct KvmHpet {
    config: u64,
    isr: u64,
    count_base: u64,
    time_base_ns: i64,
    paused_at_ns: Option<i64>,
    timers: [HpetTimer; HPET_NUM_TIMERS],
}

impl KvmHpet {
    pub(crate) fn new() -> Self {
        let mut hpet = Self {
            config: 0,
            isr: 0,
            count_base: 0,
            time_base_ns: host_monotonic_ns(),
            paused_at_ns: None,
            timers: [HpetTimer::default(); HPET_NUM_TIMERS],
        };
        hpet.reset();
        hpet
    }

    pub(crate) fn reset(&mut self) {
        self.config = 0;
        self.isr = 0;
        self.count_base = 0;
        self.time_base_ns = host_monotonic_ns();
        if self.paused_at_ns.is_some() {
            self.paused_at_ns = Some(self.time_base_ns);
        }
        for (i, t) in self.timers.iter_mut().enumerate() {
            // Advertise: interrupt routing cap (IRQs 0..23), FSB/MSI capable
            // (bit 15), 64-bit capable (bit 5), periodic capable on timer 0
            // (bit 4).
            let mut cap: u64 = (0x00ff_ffffu64 << 32) | (1 << 15) | (1 << 5);
            if i == 0 {
                cap |= 1 << 4;
            }
            *t = HpetTimer {
                config: cap,
                msi: 0,
                comp_val: u64::MAX,
                comp_rate: 0,
                time_target: 0,
            };
        }
    }

    pub(crate) fn pause(&mut self) {
        if self.paused_at_ns.is_none() {
            self.paused_at_ns = Some(host_monotonic_ns());
        }
    }

    pub(crate) fn resume(&mut self) {
        if let Some(paused) = self.paused_at_ns.take() {
            let now = host_monotonic_ns();
            let delta = now.saturating_sub(paused);
            self.time_base_ns = self.time_base_ns.saturating_add(delta);
        }
    }

    fn cap_id(&self) -> u64 {
        let rev_id: u64 = 0x01;
        let num_tim_cap: u64 = (HPET_NUM_TIMERS as u64 - 1) << 8;
        let count_size_cap: u64 = 1 << 13;
        let leg_rt_cap: u64 = 1 << 15;
        let vendor_id: u64 = 0x8086 << 16;
        let period: u64 = HPET_PERIOD_FS << 32;
        rev_id | num_tim_cap | count_size_cap | leg_rt_cap | vendor_id | period
    }

    fn current_counter(&self) -> u64 {
        if self.config & HPET_CFG_ENABLE == 0 {
            return self.count_base;
        }
        let now = self.paused_at_ns.unwrap_or_else(host_monotonic_ns);
        let elapsed_ns = now.saturating_sub(self.time_base_ns).max(0) as u128;
        let ticks = (elapsed_ns * u128::from(HPET_FREQ_HZ)) / NS_PER_SEC;
        self.count_base.wrapping_add(ticks as u64)
    }

    fn read_qword(&self, offset: usize) -> u64 {
        match offset {
            HPET_REG_CAP_ID => self.cap_id(),
            HPET_REG_CONFIG => self.config,
            HPET_REG_ISR => self.isr,
            HPET_REG_COUNTER => self.current_counter(),
            off if off >= HPET_REG_TIMERS_START => {
                let rel = off - HPET_REG_TIMERS_START;
                let idx = rel / HPET_TIMER_STRIDE;
                let reg = rel % HPET_TIMER_STRIDE;
                if idx >= HPET_NUM_TIMERS {
                    return 0;
                }
                match reg {
                    0x00 => self.timers[idx].config,
                    0x08 => self.timers[idx].comp_val,
                    0x10 => self.timers[idx].msi,
                    _ => 0,
                }
            }
            _ => 0,
        }
    }

    fn write_qword(&mut self, offset: usize, val: u64, mask: u64) {
        match offset {
            HPET_REG_CONFIG => {
                let old_enabled = self.config & HPET_CFG_ENABLE != 0;
                let writable = HPET_CFG_ENABLE | HPET_CFG_LEGACY;
                let new_cfg = (self.config & !(mask & writable))
                    | (val & mask & writable);
                let new_enabled = new_cfg & HPET_CFG_ENABLE != 0;
                if old_enabled && !new_enabled {
                    self.count_base = self.current_counter();
                } else if !old_enabled && new_enabled {
                    self.time_base_ns =
                        self.paused_at_ns.unwrap_or_else(host_monotonic_ns);
                }
                self.config = new_cfg;
            }
            HPET_REG_ISR => {
                // W1C
                self.isr &= !(val & mask);
            }
            HPET_REG_COUNTER => {
                if self.config & HPET_CFG_ENABLE == 0 {
                    self.count_base = (self.count_base & !mask) | (val & mask);
                }
            }
            off if off >= HPET_REG_TIMERS_START => {
                let rel = off - HPET_REG_TIMERS_START;
                let idx = rel / HPET_TIMER_STRIDE;
                let reg = rel % HPET_TIMER_STRIDE;
                if idx >= HPET_NUM_TIMERS {
                    return;
                }
                match reg {
                    0x00 => {
                        // Writable config bits: 1..3, 6, 8..14
                        let writable: u64 = 0x0000_7f4e;
                        let eff = mask & writable;
                        self.timers[idx].config =
                            (self.timers[idx].config & !eff) | (val & eff);
                    }
                    0x08 => {
                        self.timers[idx].comp_val =
                            (self.timers[idx].comp_val & !mask) | (val & mask);
                    }
                    0x10 => {
                        self.timers[idx].msi =
                            (self.timers[idx].msi & !mask) | (val & mask);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    pub(crate) fn mmio_rw(&mut self, rwo: RWOp) {
        match rwo {
            RWOp::Read(ro) => self.mmio_read(ro),
            RWOp::Write(wo) => self.mmio_write(wo),
        }
    }

    fn mmio_read(&self, ro: &mut ReadOp) {
        let off = ro.offset();
        let aligned = off & !0x7;
        let shift = (off & 0x7) * 8;
        let qval = self.read_qword(aligned) >> shift;
        match ro.len() {
            1 => ro.write_u8(qval as u8),
            2 => ro.write_u16(qval as u16),
            4 => ro.write_u32(qval as u32),
            8 if off & 0x7 == 0 => ro.write_u64(qval),
            _ => ro.fill(0),
        }
    }

    fn mmio_write(&mut self, wo: &mut WriteOp) {
        let off = wo.offset();
        let aligned = off & !0x7;
        let shift = (off & 0x7) * 8;
        let (val, mask) = match wo.len() {
            1 => (u64::from(wo.read_u8()) << shift, 0xffu64 << shift),
            2 => (u64::from(wo.read_u16()) << shift, 0xffffu64 << shift),
            4 => (u64::from(wo.read_u32()) << shift, 0xffff_ffffu64 << shift),
            8 if off & 0x7 == 0 => (wo.read_u64(), u64::MAX),
            _ => return,
        };
        self.write_qword(aligned, val, mask);
    }

    pub(crate) fn export(&self, boot_hrtime: i64) -> hpet::migrate::HpetV1 {
        let now = self.paused_at_ns.unwrap_or_else(host_monotonic_ns);
        let (count_base, time_base_ns) = if self.config & HPET_CFG_ENABLE != 0 {
            let elapsed_ns =
                now.saturating_sub(self.time_base_ns).max(0) as u128;
            let ticks = (elapsed_ns * u128::from(HPET_FREQ_HZ)) / NS_PER_SEC;
            (self.count_base.wrapping_add(ticks as u64), now)
        } else {
            (self.count_base, self.time_base_ns)
        };
        let timers = self.timers.map(|t| hpet::migrate::HpetTimerV1 {
            config: t.config,
            msi: t.msi,
            comp_val: t.comp_val as u32,
            comp_rate: t.comp_rate,
            time_target: t.time_target,
        });
        hpet::migrate::HpetV1 {
            config: self.config,
            isr: self.isr,
            count_base: count_base as u32,
            time_base: time_base_ns.saturating_sub(boot_hrtime),
            timers,
        }
    }

    pub(crate) fn import(
        &mut self,
        state: hpet::migrate::HpetV1,
        boot_hrtime: i64,
    ) {
        self.config = state.config;
        self.isr = state.isr;
        self.count_base = u64::from(state.count_base);
        self.time_base_ns = state.time_base.saturating_add(boot_hrtime);
        for (dst, src) in self.timers.iter_mut().zip(state.timers.iter()) {
            dst.config = src.config;
            dst.msi = src.msi;
            dst.comp_val = u64::from(src.comp_val);
            dst.comp_rate = src.comp_rate;
            dst.time_target = src.time_target;
        }
    }
}

// ============================================================================
// KVM In-Kernel Chipset State Conversions (PIC, IOAPIC, PIT, LAPIC)
// ============================================================================

pub(crate) fn pic_from_kvm(
    master: &kvm_api::kvm_pic_state,
    slave: &kvm_api::kvm_pic_state,
) -> atpic::migrate::AtPicV1 {
    fn chip_from_kvm(
        p: &kvm_api::kvm_pic_state,
    ) -> atpic::migrate::AtPicChipV1 {
        let mut status = 0u8;
        if p.init4 != 0 {
            status |= 1 << 0;
        }
        if p.auto_eoi != 0 {
            status |= 1 << 1;
        }
        if p.rotate_on_auto_eoi != 0 {
            status |= 1 << 2;
        }
        if p.special_fully_nested_mode != 0 {
            status |= 1 << 3;
        }
        if p.special_mask != 0 {
            status |= 1 << 4;
        }
        if p.poll != 0 {
            status |= 1 << 5;
        }
        if p.read_reg_select != 0 {
            status |= 1 << 6;
        }
        let mut level = [0u32; 8];
        for (i, slot) in level.iter_mut().enumerate() {
            *slot = u32::from((p.last_irr >> i) & 1);
        }
        atpic::migrate::AtPicChipV1 {
            icw_state: p.init_state,
            status,
            reg_irr: p.irr,
            reg_isr: p.isr,
            reg_imr: p.imr,
            irq_base: p.irq_base,
            lowprio: p.priority_add.wrapping_sub(1) & 7,
            elc: p.elcr,
            level,
        }
    }

    atpic::migrate::AtPicV1 {
        chips: [chip_from_kvm(master), chip_from_kvm(slave)],
    }
}

pub(crate) fn pic_to_kvm(
    state: &atpic::migrate::AtPicV1,
) -> (kvm_api::kvm_pic_state, kvm_api::kvm_pic_state) {
    fn chip_to_kvm(
        c: &atpic::migrate::AtPicChipV1,
        elcr_mask: u8,
    ) -> kvm_api::kvm_pic_state {
        let mut last_irr = 0u8;
        for (i, &lvl) in c.level.iter().enumerate() {
            if lvl != 0 {
                last_irr |= 1 << i;
            }
        }
        kvm_api::kvm_pic_state {
            last_irr,
            irr: c.reg_irr,
            imr: c.reg_imr,
            isr: c.reg_isr,
            priority_add: c.lowprio.wrapping_add(1) & 7,
            irq_base: c.irq_base,
            read_reg_select: u8::from(c.status & (1 << 6) != 0),
            poll: u8::from(c.status & (1 << 5) != 0),
            special_mask: u8::from(c.status & (1 << 4) != 0),
            init_state: c.icw_state,
            auto_eoi: u8::from(c.status & (1 << 1) != 0),
            rotate_on_auto_eoi: u8::from(c.status & (1 << 2) != 0),
            special_fully_nested_mode: u8::from(c.status & (1 << 3) != 0),
            init4: u8::from(c.status & (1 << 0) != 0),
            elcr: c.elc,
            elcr_mask,
        }
    }

    (chip_to_kvm(&state.chips[0], 0xf8), chip_to_kvm(&state.chips[1], 0xde))
}

pub(crate) fn ioapic_from_kvm(
    k: &kvm_api::kvm_ioapic_state,
) -> ioapic::migrate::IoApicV1 {
    let mut registers = [0u64; 32];
    let mut levels = [0u32; 32];
    for i in 0..kvm_api::KVM_IOAPIC_NUM_PINS {
        registers[i] = k.redirtbl[i];
        levels[i] = (k.irr >> i) & 1;
    }
    ioapic::migrate::IoApicV1 {
        id: k.id,
        reg_sel: k.ioregsel,
        registers,
        levels,
    }
}

pub(crate) fn ioapic_to_kvm(
    state: &ioapic::migrate::IoApicV1,
) -> kvm_api::kvm_ioapic_state {
    let mut redirtbl = [0u64; kvm_api::KVM_IOAPIC_NUM_PINS];
    let mut irr = 0u32;
    for i in 0..kvm_api::KVM_IOAPIC_NUM_PINS {
        redirtbl[i] = state.registers[i];
        if state.levels[i] != 0 {
            irr |= 1 << i;
        }
    }
    kvm_api::kvm_ioapic_state {
        base_address: 0xfec0_0000,
        ioregsel: state.reg_sel,
        id: state.id,
        irr,
        pad: 0,
        redirtbl,
    }
}

pub(crate) fn pit_from_kvm(
    k: &kvm_api::kvm_pit_state2,
) -> atpit::migrate::AtPitV1 {
    let channel = k.channels.map(|ch| atpit::migrate::AtPitChannelV1 {
        initial: ch.count as u16,
        reg_cr: ch.count as u16,
        reg_ol: ch.latched_count,
        reg_status: ch.status,
        mode: ch.mode,
        status: (ch.rw_mode & 0x3)
            | ((ch.read_state & 0x3) << 2)
            | ((ch.write_state & 0x3) << 4)
            | (u8::from(ch.gate != 0) << 6)
            | (u8::from(ch.bcd != 0) << 7),
        time_target: ch.count_load_time,
    });
    atpit::migrate::AtPitV1 { channel }
}

pub(crate) fn pit_to_kvm(
    state: &atpit::migrate::AtPitV1,
) -> kvm_api::kvm_pit_state2 {
    let channels = state.channel.map(|ch| kvm_api::kvm_pit_channel_state {
        count: if ch.initial == 0 { 65536 } else { u32::from(ch.initial) },
        latched_count: ch.reg_ol,
        count_latched: 0,
        status_latched: 0,
        status: ch.reg_status,
        read_state: (ch.status >> 2) & 0x3,
        write_state: (ch.status >> 4) & 0x3,
        write_latch: 0,
        rw_mode: ch.status & 0x3,
        mode: ch.mode,
        bcd: u8::from(ch.status & (1 << 7) != 0),
        gate: u8::from(ch.status & (1 << 6) != 0),
        count_load_time: ch.time_target,
    });
    kvm_api::kvm_pit_state2 { channels, flags: 0, reserved: [0; 9] }
}

fn read_apic_u32(regs: &[u8; kvm_api::KVM_APIC_REG_SIZE], off: usize) -> u32 {
    u32::from_le_bytes(regs[off..off + 4].try_into().unwrap())
}

fn write_apic_u32(
    regs: &mut [u8; kvm_api::KVM_APIC_REG_SIZE],
    off: usize,
    val: u32,
) {
    regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

pub(crate) fn lapic_from_kvm(
    k: &kvm_api::kvm_lapic_state,
    apic_base: u64,
) -> LapicV1 {
    let r = &k.regs;
    let mut isr = [0u32; 8];
    let mut tmr = [0u32; 8];
    let mut irr = [0u32; 8];
    for i in 0..8 {
        isr[i] = read_apic_u32(r, 0x100 + i * 0x10);
        tmr[i] = read_apic_u32(r, 0x180 + i * 0x10);
        irr[i] = read_apic_u32(r, 0x200 + i * 0x10);
    }
    let icr_lo = u64::from(read_apic_u32(r, 0x300));
    let icr_hi = u64::from(read_apic_u32(r, 0x310));
    LapicV1 {
        page: LapicPageV1 {
            id: read_apic_u32(r, 0x020),
            version: read_apic_u32(r, 0x030),
            tpr: read_apic_u32(r, 0x080),
            apr: read_apic_u32(r, 0x090),
            ldr: read_apic_u32(r, 0x0d0),
            dfr: read_apic_u32(r, 0x0e0),
            svr: read_apic_u32(r, 0x0f0),
            isr,
            tmr,
            irr,
            esr: read_apic_u32(r, 0x280),
            lvt_cmci: read_apic_u32(r, 0x2f0),
            icr: icr_lo | (icr_hi << 32),
            lvt_timer: read_apic_u32(r, 0x320),
            lvt_thermal: read_apic_u32(r, 0x330),
            lvt_pcint: read_apic_u32(r, 0x340),
            lvt_lint0: read_apic_u32(r, 0x350),
            lvt_lint1: read_apic_u32(r, 0x360),
            lvt_error: read_apic_u32(r, 0x370),
            icr_timer: read_apic_u32(r, 0x380),
            dcr_timer: read_apic_u32(r, 0x3e0),
        },
        msr_apicbase: apic_base,
        timer_target: 0,
        esr_pending: 0,
    }
}

pub(crate) fn lapic_to_kvm(state: &LapicV1) -> kvm_api::kvm_lapic_state {
    let mut k = kvm_api::kvm_lapic_state::default();
    let r = &mut k.regs;
    let p = &state.page;
    write_apic_u32(r, 0x020, p.id);
    write_apic_u32(r, 0x030, p.version);
    write_apic_u32(r, 0x080, p.tpr);
    write_apic_u32(r, 0x090, p.apr);
    write_apic_u32(r, 0x0d0, p.ldr);
    write_apic_u32(r, 0x0e0, p.dfr);
    write_apic_u32(r, 0x0f0, p.svr);
    for i in 0..8 {
        write_apic_u32(r, 0x100 + i * 0x10, p.isr[i]);
        write_apic_u32(r, 0x180 + i * 0x10, p.tmr[i]);
        write_apic_u32(r, 0x200 + i * 0x10, p.irr[i]);
    }
    write_apic_u32(r, 0x280, p.esr);
    write_apic_u32(r, 0x2f0, p.lvt_cmci);
    write_apic_u32(r, 0x300, p.icr as u32);
    write_apic_u32(r, 0x310, (p.icr >> 32) as u32);
    write_apic_u32(r, 0x320, p.lvt_timer);
    write_apic_u32(r, 0x330, p.lvt_thermal);
    write_apic_u32(r, 0x340, p.lvt_pcint);
    write_apic_u32(r, 0x350, p.lvt_lint0);
    write_apic_u32(r, 0x360, p.lvt_lint1);
    write_apic_u32(r, 0x370, p.lvt_error);
    write_apic_u32(r, 0x380, p.icr_timer);
    write_apic_u32(r, 0x3e0, p.dcr_timer);
    k
}
