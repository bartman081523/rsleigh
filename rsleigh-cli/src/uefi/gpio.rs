//! UEFI GPIO table detection and coreboot header generation.
//!
//! Two native (no-Ghidra) backends live here:
//!
//! * `alderlake` — a faithful port of coreboot `util/bios2gpio`'s detector,
//!   parser, merger, and coreboot `pad_config` header generator. Output is
//!   semantically identical to `bios2gpio.py` on Z690 images.
//! * `amd-sb800` — a generic, evidence-first scanner for AMD SB800/SB850-family
//!   firmware (used by the ASRock 870 Extreme3 R2.0 port). It decodes the
//!   executable sections of UEFI PE/TE modules with `iced-x86`, tracks register
//!   immediates and stack slots per basic block, and reports accesses to the
//!   `0xFED80000` ACPI MMIO window (GPIO `0x100`, IOMUX `0xD00`, SMI `0x200`,
//!   PMIO `0x300`, MISC `0xE00`, ...), including RMW helper calls and strict
//!   AGESA `GPIO_CONTROL` / `SCI_MAP_CONTROL` / `ACPI_REG_WRITE` table scans.
//!
//! The AMD backend never invents pin configurations: it emits only addresses,
//! immediates, and tables that are literally present in the image, plus
//! explicit limitations when the firmware is not understood.

use super::{is_efi_executable, parse_te_image, scan_firmware, FirmwareScan};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess, OpKind,
    Register,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

// ============================================================================
// Alder Lake (bios2gpio port)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PadMode {
    Gpio,
    Nf1,
    Nf2,
    Nf3,
    Nf4,
    Nf5,
    Nf6,
    Nf7,
}

impl PadMode {
    pub fn name(self) -> &'static str {
        match self {
            PadMode::Gpio => "GPIO",
            PadMode::Nf1 => "NF1",
            PadMode::Nf2 => "NF2",
            PadMode::Nf3 => "NF3",
            PadMode::Nf4 => "NF4",
            PadMode::Nf5 => "NF5",
            PadMode::Nf6 => "NF6",
            PadMode::Nf7 => "NF7",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadDirection {
    Input,
    Output,
}

impl PadDirection {
    pub fn name(self) -> &'static str {
        match self {
            PadDirection::Input => "INPUT",
            PadDirection::Output => "OUTPUT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadPull {
    None,
    Dn5k,
    Dn20k,
    Up1k,
    Up2k,
    Up5k,
    Up20k,
    Up1k2k,
    Native,
}

impl PadPull {
    pub fn from_raw(v: u32) -> Self {
        match v {
            0x0 => PadPull::None,
            0x2 => PadPull::Dn5k,
            0x4 => PadPull::Dn20k,
            0x9 => PadPull::Up1k,
            0xB => PadPull::Up2k,
            0xA => PadPull::Up5k,
            0xC => PadPull::Up20k,
            0xD => PadPull::Up1k2k,
            0xF => PadPull::Native,
            _ => PadPull::None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PadPull::None => "NONE",
            PadPull::Dn5k => "DN_5K",
            PadPull::Dn20k => "DN_20K",
            PadPull::Up1k => "UP_1K",
            PadPull::Up2k => "UP_2K",
            PadPull::Up5k => "UP_5K",
            PadPull::Up20k => "UP_20K",
            PadPull::Up1k2k => "UP_1K_2K",
            PadPull::Native => "NATIVE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadReset {
    Pwrok,
    Deep,
    Pltrst,
    Rsmrst,
}

impl PadReset {
    pub fn from_raw(v: u32) -> Self {
        match v {
            0b00 => PadReset::Pwrok,
            0b01 => PadReset::Deep,
            0b10 => PadReset::Pltrst,
            0b11 => PadReset::Rsmrst,
            _ => PadReset::Pltrst,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PadReset::Pwrok => "PWROK",
            PadReset::Deep => "DEEP",
            PadReset::Pltrst => "PLTRST",
            PadReset::Rsmrst => "RSMRST",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadTrigger {
    Level,
    EdgeSingle,
    Off,
    EdgeBoth,
}

impl PadTrigger {
    pub fn from_raw(v: u32) -> Self {
        match v {
            0b00 => PadTrigger::Level,
            0b01 => PadTrigger::EdgeSingle,
            0b10 => PadTrigger::Off,
            0b11 => PadTrigger::EdgeBoth,
            _ => PadTrigger::Off,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PadTrigger::Level => "LEVEL",
            PadTrigger::EdgeSingle => "EDGE_SINGLE",
            PadTrigger::Off => "OFF",
            PadTrigger::EdgeBoth => "EDGE_BOTH",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AlderLakeGpioPadConfig {
    pub dw0: u32,
    pub dw1: u32,
    pub dw2: u32,
    pub dw3: u32,
}

impl AlderLakeGpioPadConfig {
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 8 {
            return None;
        }
        let dw0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let dw1 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let dw2 = if raw.len() >= 12 {
            u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
        } else {
            0
        };
        let dw3 = if raw.len() >= 16 {
            u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
        } else {
            0
        };
        Some(Self { dw0, dw1, dw2, dw3 })
    }

    pub fn pad_mode_raw(&self) -> u32 {
        (self.dw0 >> 10) & 0xF
    }

    pub fn pad_mode(&self) -> PadMode {
        match self.pad_mode_raw() {
            0 => PadMode::Gpio,
            1 => PadMode::Nf1,
            2 => PadMode::Nf2,
            3 => PadMode::Nf3,
            4 => PadMode::Nf4,
            5 => PadMode::Nf5,
            6 => PadMode::Nf6,
            7 => PadMode::Nf7,
            _ => PadMode::Gpio,
        }
    }

    pub fn rxtx_config(&self) -> u32 {
        (self.dw0 >> 8) & 0x3
    }

    pub fn direction(&self) -> PadDirection {
        if self.rxtx_config() == 2 {
            PadDirection::Output
        } else {
            PadDirection::Input
        }
    }

    pub fn output_value(&self) -> u8 {
        if self.dw0 & 1 != 0 {
            1
        } else {
            0
        }
    }

    pub fn reset_config(&self) -> PadReset {
        PadReset::from_raw((self.dw0 >> 30) & 0x3)
    }

    pub fn termination(&self) -> PadPull {
        PadPull::from_raw((self.dw1 >> 10) & 0xF)
    }

    pub fn has_interrupt(&self) -> bool {
        self.dw0 & (0x1 << 20 | 0x1 << 19 | 0x1 << 18 | 0x1 << 17) != 0
    }

    pub fn trigger_type(&self) -> PadTrigger {
        PadTrigger::from_raw((self.dw0 >> 25) & 0x3)
    }

    pub fn interrupt_type(&self) -> &'static str {
        if self.dw0 & (0x1 << 20) != 0 {
            "APIC"
        } else if self.dw0 & (0x1 << 19) != 0 {
            "SCI"
        } else if self.dw0 & (0x1 << 18) != 0 {
            "SMI"
        } else if self.dw0 & (0x1 << 17) != 0 {
            "NMI"
        } else {
            "NONE"
        }
    }

    pub fn rx_invert(&self) -> bool {
        self.dw0 & (0x1 << 23) != 0
    }

    pub fn validate(&self) -> bool {
        if self.dw0 == 0 && self.dw1 == 0 {
            return false;
        }
        if self.dw0 == 0xFFFF_FFFF || self.dw1 == 0xFFFF_FFFF {
            return false;
        }
        // Alder Lake S uses the 3-bit Pad Mode field (DW0[12:10]);
        // DW0[15:14] are reserved and must be zero (gpio_defs.h /
        // intelp2m adl DW0 layout).
        if (self.dw0 >> 10) & 0xF > 7 {
            return false;
        }
        if (self.dw0 >> 14) & 0x3 != 0 {
            return false;
        }
        // DW1[13:10] Termination: only the documented pull encodings are
        // valid (0,2,4,9..=13,15); 1,3,5..=8,14 are reserved.
        let term = (self.dw1 >> 10) & 0xF;
        if !matches!(term, 0 | 2 | 4 | 9 | 10 | 11 | 12 | 13 | 15) {
            return false;
        }
        // DW1[17:14] IOStandbyState: 0..=9 and 15 (IGNORE) are valid.
        let ios = (self.dw1 >> 14) & 0xF;
        if ios > 9 && ios != 15 {
            return false;
        }
        // Note: PAD_CFG_TERM_GPO(pad, val, pull, rst) is a legitimate
        // upstream output-with-termination macro (e.g. GPD12 on ms7d25),
        // so output+non-NONE termination must NOT be rejected.
        true
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AlderLakePad {
    pub index: usize,
    pub name: String,
    pub group: String,
    pub local_index: usize,
    pub offset: usize,
    pub is_vgpio: bool,
    pub dw0: String,
    pub dw1: String,
    pub mode: String,
    pub direction: String,
    pub output_value: Option<u8>,
    pub reset: String,
    pub termination: String,
    pub interrupt: String,
    pub trigger: String,
    pub rx_invert: bool,
}

impl AlderLakePad {
    fn from_config(
        index: usize,
        name: String,
        group: String,
        local_index: usize,
        offset: usize,
        is_vgpio: bool,
        cfg: &AlderLakeGpioPadConfig,
    ) -> Self {
        let mode = cfg.pad_mode();
        let dir = cfg.direction();
        Self {
            index,
            name,
            group,
            local_index,
            offset,
            is_vgpio,
            dw0: format!("0x{:08x}", cfg.dw0),
            dw1: format!("0x{:08x}", cfg.dw1),
            mode: mode.name().to_string(),
            direction: if mode == PadMode::Gpio {
                dir.name().to_string()
            } else {
                "N/A".to_string()
            },
            output_value: if dir == PadDirection::Output {
                Some(cfg.output_value())
            } else {
                None
            },
            reset: cfg.reset_config().name().to_string(),
            termination: cfg.termination().name().to_string(),
            interrupt: cfg.interrupt_type().to_string(),
            trigger: if cfg.has_interrupt() {
                cfg.trigger_type().name().to_string()
            } else {
                "N/A".to_string()
            },
            rx_invert: cfg.rx_invert(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GpioTableEntry {
    pub offset: usize,
    pub config: AlderLakeGpioPadConfig,
}

#[derive(Debug, Clone)]
pub struct DetectedGpioTable {
    pub offset: usize,
    pub entry_size: usize,
    pub entry_count: usize,
    pub total_size: usize,
    pub entries: Vec<GpioTableEntry>,
    pub confidence: f64,
    pub is_signature_match: bool,
    pub is_vgpio: bool,
    pub is_merged: bool,
    pub split_point: Option<usize>,
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedGpioTable {
    pub table_index: usize,
    pub offset: usize,
    pub entry_count: usize,
    pub confidence: f64,
    pub file: String,
    pub is_vgpio: bool,
    pub pads: Vec<AlderLakePad>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlderLakeGpioReport {
    pub platform: &'static str,
    pub modules_scanned: usize,
    pub rejected_candidates: usize,
    pub tables: Vec<ParsedGpioTable>,
    pub merged_pads: Vec<AlderLakePad>,
    pub coreboot_header: String,
    pub limitations: Vec<String>,
}

/// Returns true when a DW0/DW1 pair matches the bit layout produced by an
/// upstream coreboot `gpio_defs.h` pad macro on Alder Lake S (including
/// `PAD_CFG_NF`, `PAD_CFG_GPI_TRIG_OWN`, `PAD_CFG_GPO`, `PAD_CFG_TERM_GPO`,
/// `PAD_CFG_GPI_APIC_LOW`, `PAD_CFG_GPI_SCI`, `PAD_CFG_GPI_SMI`, `PAD_NC`).
///
/// Random/ASCII/x86-code words occasionally satisfy the coarse field ranges;
/// requiring the unused bits (DW0[7:2] except ownership bit 4) to be zero and
/// requiring a consistent trigger/route combination removes those false
/// positives before table acceptance.
fn is_macro_like(dw0: u32, dw1: u32) -> bool {
    let mode = (dw0 >> 10) & 0xF;
    let rst = (dw0 >> 30) & 0x3;
    // DW0[7:2]: only bit 4 (PAD_CFG_OWN_GPIO_DRIVER) may be set by macros.
    if dw0 & 0xEC != 0 {
        return false;
    }
    if mode == 0 {
        // GPIO pad. Trigger (DW0[26:25]) must match the route (DW0[20:17]).
        let route = (dw0 >> 17) & 0xF;
        let trig = (dw0 >> 25) & 0x3;
        if route == 0 && trig != 0b10 {
            return false;
        }
        if route != 0 && trig == 0b10 {
            return false;
        }
        // Known GPIO fields: TX/RX state (1:0), TX/RX disable (9:8),
        // MODE (12:10), route (20:17), RXTXENCFG (22:21), RXINV (23),
        // PREGFRXSEL (24), TRIG (26:25), NAFVWE (27), RXRAW1 (28),
        // RXPADSTSEL (29), RESET (31:30), OWN (4).
        let known = (0x3 << 30)
            | (0x7 << 10)
            | (0x3 << 0)
            | (0x3 << 8)
            | (0xF << 17)
            | (0x3 << 21)
            | (1 << 23)
            | (1 << 24)
            | (0x3 << 25)
            | (1 << 27)
            | (1 << 28)
            | (1 << 29)
            | (1 << 4);
        if dw0 & !known != 0 {
            return false;
        }
        // Upstream GPIO outputs with termination are allowed (TERM_GPO).
        let _ = (rst, dw1);
        true
    } else {
        // Native functions 1..=7: upstream PAD_CFG_NF* macros set only
        // PAD_FUNC(NFx) | PAD_RESET(rst) in DW0 and PAD_PULL | PAD_IOSSTATE
        // in DW1.
        let known = (0x7 << 10) | (0x3 << 30);
        dw0 & !known == 0
    }
}

fn is_plausible_pad_table(entries: &[GpioTableEntry]) -> bool {
    if entries.len() < 20 {
        return false;
    }
    let mut zero_dw0 = 0usize;
    let mut macro_like = 0usize;
    let mut modes = [false; 8];
    for e in entries {
        if e.config.dw0 == 0 {
            zero_dw0 += 1;
        }
        let mode = ((e.config.dw0 >> 10) & 0x7) as usize;
        modes[mode] = true;
        if is_macro_like(e.config.dw0, e.config.dw1) {
            macro_like += 1;
        }
    }
    let n = entries.len() as f64;
    let distinct_modes = modes.iter().filter(|&&m| m).count();
    (zero_dw0 as f64 / n) <= 0.02
        && (macro_like as f64 / n) >= 0.6
        && distinct_modes >= 2
}

fn strict_vgpio_table(entries: &[GpioTableEntry]) -> bool {
    if entries.len() < 10 || entries.len() > 100 {
        return false;
    }
    let n = entries.len() as f64;
    let mut deep = 0usize;
    let mut nafvwe = 0usize;
    let mut dw1_zero = 0usize;
    let mut has_irq = 0usize;
    let mut macro_like = 0usize;
    for e in entries {
        let dw0 = e.config.dw0;
        let dw1 = e.config.dw1;
        if (dw0 >> 30) & 0x3 == 0b01 {
            deep += 1;
        }
        if dw0 & (1 << 27) != 0 {
            nafvwe += 1;
        }
        if dw1 == 0 {
            dw1_zero += 1;
        }
        if dw0 & (0xF << 17) != 0 {
            has_irq += 1;
        }
        let known = (0x3 << 30)
            | (0x7 << 10)
            | (0x3 << 0)
            | (0x3 << 8)
            | (0x3 << 25)
            | (1 << 27);
        if dw0 & !known == 0 {
            macro_like += 1;
        }
    }
    (deep as f64 / n) >= 0.8
        && ((nafvwe as f64 / n) >= 0.25 || (dw1_zero as f64 / n) >= 0.8)
        && (dw1_zero as f64 / n) >= 0.5
        && has_irq == 0
        && (macro_like as f64 / n) >= 0.8
}

pub const ALDERLAKE_S_GROUPS_ORDER: &[(&str, usize)] = &[
    ("GPP_I", 23),
    ("GPP_R", 22),
    ("GPP_J", 12),
    ("GPP_B", 24),
    ("GPP_G", 8),
    ("GPP_H", 24),
    ("GPD", 13),
    ("GPP_A", 15),
    ("GPP_C", 24),
    ("GPP_S", 8),
    ("GPP_E", 22),
    ("GPP_K", 12),
    ("GPP_F", 24),
    ("GPP_D", 24),
];

pub const ALDERLAKE_GPIO_SIGNATURE: &[(u32, u32)] = &[
    (0, 2),
    (1, 2),
    (1, 2),
    (1, 2),
    (1, 2),
];

pub fn get_pad_name(group: &str, index: usize) -> String {
    if group.starts_with("VGPIO") {
        return match group {
            "VGPIO" => format!("VGPIO_{index}"),
            "VGPIO_0" => format!("VGPIO_USB_{index}"),
            "VGPIO_PCIE" => format!("VGPIO_PCIE_{index}"),
            _ => format!("{group}{index}"),
        };
    }
    format!("{group}{index}")
}

pub fn resolve_global_pad_name(global_index: usize) -> Option<(String, usize)> {
    let mut current = 0usize;
    for &(group, count) in ALDERLAKE_S_GROUPS_ORDER {
        if global_index < current + count {
            return Some((group.to_string(), global_index - current));
        }
        current += count;
    }
    None
}

fn is_vgpio_table(entries: &[GpioTableEntry]) -> bool {
    strict_vgpio_table(entries)
}

fn calculate_confidence(entries: &[GpioTableEntry]) -> f64 {
    if entries.is_empty() || entries.len() > 350 {
        return 0.0;
    }
    (entries.len() as f64 / 100.0).min(1.0)
}

#[derive(Default)]
struct RejectedStats {
    total: usize,
    signature: usize,
    fixed: usize,
    vgpio: usize,
}

pub fn scan_for_signature(data: &[u8], entry_size: usize) -> Vec<DetectedGpioTable> {
    scan_for_signature_stats(data, entry_size, &mut RejectedStats::default())
}

fn scan_for_signature_stats(
    data: &[u8],
    entry_size: usize,
    rejected: &mut RejectedStats,
) -> Vec<DetectedGpioTable> {
    let mut tables = Vec::new();
    if entry_size == 0 {
        return tables;
    }
    let data_len = data.len();
    let sig_len = ALDERLAKE_GPIO_SIGNATURE.len();
    let stride = entry_size;
    let stop = data_len.saturating_sub(stride * sig_len);
    let mut offset = 0usize;
    while offset < stop {
        let mut matched = true;
        for (i, &(expected_mode, expected_reset)) in ALDERLAKE_GPIO_SIGNATURE.iter().enumerate() {
            let p_off = offset + i * stride;
            if p_off + 4 > data_len {
                matched = false;
                break;
            }
            let dw0 = u32::from_le_bytes([
                data[p_off],
                data[p_off + 1],
                data[p_off + 2],
                data[p_off + 3],
            ]);
            let mode = (dw0 >> 10) & 0xF;
            let reset = (dw0 >> 30) & 0x3;
            if mode != expected_mode || reset != expected_reset {
                matched = false;
                break;
            }
        }
        if matched {
            let mut current_offset = offset;
            let mut entries: Vec<GpioTableEntry> = Vec::new();
            let mut invalid_streak = 0usize;
            while current_offset + entry_size <= data_len && entries.len() < 320 {
                let slice = &data[current_offset..current_offset + entry_size];
                if let Some(cfg) = AlderLakeGpioPadConfig::from_bytes(slice) {
                    if cfg.validate() {
                        entries.push(GpioTableEntry {
                            offset: current_offset,
                            config: cfg,
                        });
                        current_offset += entry_size;
                        invalid_streak = 0;
                    } else {
                        invalid_streak += 1;
                        if invalid_streak > 2 {
                            break;
                        }
                        current_offset += entry_size;
                    }
                } else {
                    break;
                }
            }
            if entries.len() >= 20 {
                if is_plausible_pad_table(&entries) || strict_vgpio_table(&entries) {
                    let is_vgpio = is_vgpio_table(&entries);
                    tables.push(DetectedGpioTable {
                        offset,
                        entry_size,
                        entry_count: entries.len(),
                        total_size: entries.len() * entry_size,
                        entries,
                        confidence: 100.0,
                        is_signature_match: true,
                        is_vgpio,
                        is_merged: false,
                        split_point: None,
                        file: None,
                    });
                } else {
                    rejected.total += 1;
                    rejected.signature += 1;
                }
            }
        }
        offset += stride;
    }
    tables
}

fn scan_fixed_size_entries_stats(
    data: &[u8],
    entry_size: usize,
    min_entries: usize,
    rejected: &mut RejectedStats,
) -> Vec<DetectedGpioTable> {
    let mut tables = Vec::new();
    if entry_size < 8 {
        return tables;
    }
    let data_len = data.len();
    let max_scan_entries = 350usize;
    let mut offset = 0usize;
    let floor = data_len.saturating_sub(entry_size * min_entries);
    while offset < floor {
        let mut valid_count = 0usize;
        let mut current_offset = offset;
        let mut entries: Vec<GpioTableEntry> = Vec::new();
        while current_offset + entry_size <= data_len && valid_count < max_scan_entries {
            let slice = &data[current_offset..current_offset + entry_size];
            match AlderLakeGpioPadConfig::from_bytes(slice) {
                Some(cfg) if cfg.validate() => {
                    valid_count += 1;
                    entries.push(GpioTableEntry {
                        offset: current_offset,
                        config: cfg,
                    });
                    current_offset += entry_size;
                }
                _ => break,
            }
        }
        if valid_count >= min_entries && valid_count < max_scan_entries {
            let plausible = is_plausible_pad_table(&entries);
            let vgpio = strict_vgpio_table(&entries);
            if (plausible && valid_count > 100) || vgpio {
                let confidence = calculate_confidence(&entries);
                tables.push(DetectedGpioTable {
                    offset,
                    entry_size,
                    entry_count: valid_count,
                    total_size: valid_count * entry_size,
                    entries,
                    confidence,
                    is_signature_match: false,
                    is_vgpio: vgpio && !plausible,
                    is_merged: false,
                    split_point: None,
                    file: None,
                });
            } else if valid_count >= 20 {
                rejected.total += 1;
                rejected.fixed += 1;
            }
            offset = current_offset;
        } else {
            offset += entry_size;
        }
    }
    tables
}

fn scan_for_vgpios_stats(
    data: &[u8],
    entry_size: usize,
    min_entries: usize,
    max_entries: usize,
    rejected: &mut RejectedStats,
) -> Vec<DetectedGpioTable> {
    let mut tables = Vec::new();
    let data_len = data.len();
    let floor = data_len.saturating_sub(entry_size * min_entries);
    let mut offset = 0usize;
    while offset < floor {
        // Fast prefilter: a VGPIO chain must start with a valid DEEP pad.
        let first_ok = AlderLakeGpioPadConfig::from_bytes(&data[offset..offset + entry_size])
            .map(|c| c.validate() && (c.dw0 >> 30) & 0x3 == 0b01)
            .unwrap_or(false);
        if !first_ok {
            offset += 4;
            continue;
        }
        let mut valid_count = 0usize;
        let mut current_offset = offset;
        let mut entries: Vec<GpioTableEntry> = Vec::new();
        while current_offset + entry_size <= data_len && valid_count < max_entries {
            let slice = &data[current_offset..current_offset + entry_size];
            match AlderLakeGpioPadConfig::from_bytes(slice) {
                Some(cfg) if cfg.validate() => {
                    valid_count += 1;
                    entries.push(GpioTableEntry {
                        offset: current_offset,
                        config: cfg,
                    });
                    current_offset += entry_size;
                }
                _ => break,
            }
        }
        if valid_count >= min_entries && valid_count <= max_entries {
            if strict_vgpio_table(&entries) {
                let confidence = calculate_confidence(&entries);
                tables.push(DetectedGpioTable {
                    offset,
                    entry_size,
                    entry_count: valid_count,
                    total_size: valid_count * entry_size,
                    entries,
                    confidence,
                    is_signature_match: false,
                    is_vgpio: true,
                    is_merged: false,
                    split_point: None,
                    file: None,
                });
            } else if valid_count >= 10 {
                rejected.total += 1;
                rejected.vgpio += 1;
            }
            offset = current_offset;
        } else {
            offset += 4;
        }
    }
    tables
}

fn scan_for_tables_alderlake_stats(
    data: &[u8],
    min_entries: usize,
    rejected: &mut RejectedStats,
) -> Vec<DetectedGpioTable> {
    let mut all_tables: Vec<DetectedGpioTable> = Vec::new();
    for entry_size in [8usize, 12, 16] {
        all_tables.extend(scan_for_signature_stats(data, entry_size, rejected));
    }
    let has_large = all_tables.iter().any(|t| t.entry_count > 200);
    if has_large {
        for entry_size in [12usize, 16] {
            for table in scan_for_vgpios_stats(data, entry_size, 10, 100, rejected) {
                let is_dup = all_tables
                    .iter()
                    .any(|t| t.offset == table.offset && t.entry_size == table.entry_size);
                if !is_dup {
                    all_tables.push(table);
                }
            }
        }
        return all_tables;
    }
    for entry_size in [8usize, 12, 16, 20] {
        for table in scan_fixed_size_entries_stats(data, entry_size, min_entries, rejected) {
            let is_dup = all_tables
                .iter()
                .any(|t| t.offset == table.offset && t.entry_size == table.entry_size);
            if !is_dup {
                all_tables.push(table);
            }
        }
    }
    all_tables
}

fn filter_best_tables(tables: Vec<DetectedGpioTable>) -> Vec<DetectedGpioTable> {
    let sig_matches: Vec<DetectedGpioTable> = tables
        .iter()
        .filter(|t| t.is_signature_match)
        .cloned()
        .collect();
    let vgpio_tables: Vec<DetectedGpioTable> = tables
        .iter()
        .filter(|t| t.is_vgpio)
        .cloned()
        .collect();
    let mut regular_tables: Vec<DetectedGpioTable> = tables
        .iter()
        .filter(|t| !t.is_signature_match && !t.is_vgpio)
        .cloned()
        .collect();
    let mut result: Vec<DetectedGpioTable> = Vec::new();

    if !sig_matches.is_empty() {
        let mut sig = sig_matches;
        sig.sort_by_key(|t| (t.entry_count as i64 - 252).abs());
        result.push(sig.remove(0));
    } else if !regular_tables.is_empty() {
        regular_tables.sort_by_key(|t| t.offset);
        let mut merged_candidates: Vec<DetectedGpioTable> = Vec::new();
        for i in 0..regular_tables.len() {
            let t1 = &regular_tables[i];
            for j in (i + 1)..regular_tables.len() {
                let t2 = &regular_tables[j];
                if t1.entry_size != t2.entry_size {
                    continue;
                }
                let offset_diff = t2.offset as i64 - (t1.offset as i64 + t1.total_size as i64);
                if offset_diff >= 4096 {
                    break;
                }
                let count_sum = t1.entry_count + t2.entry_count;
                if (240..=270).contains(&count_sum) && (0..4096).contains(&offset_diff) {
                    let mut merged_entries = t1.entries.clone();
                    merged_entries.extend(t2.entries.clone());
                    if !is_plausible_pad_table(&merged_entries) {
                        continue;
                    }
                    let entry_count = merged_entries.len();
                    merged_candidates.push(DetectedGpioTable {
                        offset: t1.offset,
                        entry_size: t1.entry_size,
                        entry_count,
                        total_size: t1.total_size + t2.total_size + offset_diff as usize,
                        entries: merged_entries,
                        confidence: 100.0,
                        is_signature_match: false,
                        is_vgpio: false,
                        is_merged: true,
                        split_point: Some(t1.entry_count),
                        file: None,
                    });
                }
            }
        }
        if !merged_candidates.is_empty() {
            merged_candidates.sort_by_key(|t| {
                let dev = (t.entry_count as i64 - 255).abs();
                let split_score = match t.split_point {
                    Some(sp) if (sp as i64 - 113).abs() < 5 => -10,
                    _ => 0,
                };
                dev + split_score
            });
            result.push(merged_candidates.remove(0));
        } else {
            regular_tables.sort_by(|a, b| {
                b.confidence
                    .partial_cmp(&a.confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            result.push(regular_tables.remove(0));
        }
    }

    if !vgpio_tables.is_empty() {
        let mut candidates: BTreeMap<usize, Vec<DetectedGpioTable>> = BTreeMap::new();
        candidates.insert(12, Vec::new());
        candidates.insert(38, Vec::new());
        candidates.insert(80, Vec::new());
        for vt in vgpio_tables {
            let count = vt.entries.len();
            let best_size = if (8..=20).contains(&count) {
                Some(12)
            } else if (25..=60).contains(&count) {
                Some(38)
            } else if (65..=100).contains(&count) {
                Some(80)
            } else {
                None
            };
            if let Some(size) = best_size {
                candidates.get_mut(&size).unwrap().push(vt);
            }
        }
        let mut filtered: Vec<DetectedGpioTable> = Vec::new();
        for (size, mut list) in candidates {
            if list.is_empty() {
                continue;
            }
            let score = |t: &DetectedGpioTable| -> f64 {
                let c = t.entries.len();
                if c == 0 {
                    return 0.0;
                }
                let nafvwe = t
                    .entries
                    .iter()
                    .filter(|e| e.config.dw0 & (1 << 27) != 0)
                    .count();
                let deep = t
                    .entries
                    .iter()
                    .filter(|e| (e.config.dw0 >> 30) & 0x3 == 0b01)
                    .count();
                nafvwe as f64 / c as f64 + deep as f64 / c as f64
            };
            list.sort_by(|a, b| {
                score(b)
                    .partial_cmp(&score(a))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            let best = list.remove(0);
            if score(&best) > 0.6 {
                let is_dup = filtered.iter().any(|t| {
                    let c = t.entry_count;
                    (size == 12 && (8..=20).contains(&c))
                        || (size == 38 && (25..=60).contains(&c))
                        || (size == 80 && (65..=100).contains(&c))
                });
                if !is_dup {
                    filtered.push(best);
                }
            }
        }
        filtered.sort_by_key(|t| t.entry_count);
        result.extend(filtered);
    }
    result
}

pub fn parse_alderlake_tables(tables: &[DetectedGpioTable]) -> Vec<ParsedGpioTable> {
    let mut results = Vec::new();
    for (idx, table) in tables.iter().enumerate() {
        let is_vgpio = table.is_vgpio;
        let vgpio_group = if is_vgpio {
            if (10..=14).contains(&table.entry_count) {
                Some("VGPIO_0")
            } else if (35..=42).contains(&table.entry_count) {
                Some("VGPIO")
            } else if (75..=85).contains(&table.entry_count) {
                Some("VGPIO_PCIE")
            } else {
                None
            }
        } else {
            None
        };
        let mut pads = Vec::new();
        for (i, entry) in table.entries.iter().enumerate() {
            let (group, local_index, pad_name) = if let Some(g) = vgpio_group {
                (g.to_string(), i, get_pad_name(g, i))
            } else if let Some((g, local)) = resolve_global_pad_name(i) {
                (g.clone(), local, get_pad_name(&g, local))
            } else {
                ("".to_string(), 0, format!("UNKNOWN_{i}"))
            };
            if pad_name.contains("UNKNOWN") {
                continue;
            }
            pads.push(AlderLakePad::from_config(
                i,
                pad_name,
                group,
                local_index,
                entry.offset,
                is_vgpio,
                &entry.config,
            ));
        }
        results.push(ParsedGpioTable {
            table_index: idx,
            offset: table.offset,
            entry_count: table.entry_count,
            confidence: table.confidence,
            file: table.file.clone().unwrap_or_else(|| "unknown".to_string()),
            is_vgpio,
            pads,
        });
    }
    results
}

pub fn merge_alderlake_tables(tables: &[ParsedGpioTable]) -> Vec<AlderLakePad> {
    let mut all_pads: Vec<AlderLakePad> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for table in tables {
        for pad in &table.pads {
            if seen.insert(pad.name.clone()) {
                all_pads.push(pad.clone());
            }
        }
    }
    let group_priority = |g: &str| -> i32 {
        match g {
            "GPP_I" => 0,
            "GPP_R" => 1,
            "GPP_J" => 2,
            "GPP_B" => 3,
            "GPP_G" => 4,
            "GPP_H" => 5,
            "GPD" => 6,
            "GPP_A" => 7,
            "GPP_C" => 8,
            "GPP_S" => 9,
            "GPP_E" => 10,
            "GPP_K" => 11,
            "GPP_F" => 12,
            "GPP_D" => 13,
            "VGPIO" => 14,
            "VGPIO_0" => 15,
            "VGPIO_PCIE" => 16,
            _ => 99,
        }
    };
    all_pads.sort_by(|a, b| {
        group_priority(&a.group)
            .cmp(&group_priority(&b.group))
            .then_with(|| a.name.cmp(&b.name))
    });
    all_pads
}

fn term_coreboot(pad: &AlderLakePad) -> &'static str {
    match pad.termination.as_str() {
        "NONE" => "NONE",
        "DN_5K" => "DN_5K",
        "DN_20K" => "DN_20K",
        "UP_1K" => "UP_1K",
        "UP_2K" => "UP_2K",
        "UP_5K" => "UP_5K",
        "UP_20K" => "UP_20K",
        "UP_1K_2K" => "UP_2K",
        "NATIVE" => "NATIVE",
        _ => "NONE",
    }
}

fn generate_pad_macro(pad: &AlderLakePad) -> String {
    let pad_name = &pad.name;
    let mode = pad.mode.as_str();
    let direction = pad.direction.as_str();
    let output_value = pad.output_value.unwrap_or(0);
    let reset = pad.reset.as_str();
    let term = term_coreboot(pad);
    let interrupt = pad.interrupt.as_str();
    if pad.is_vgpio {
        let mut flags: Vec<String> = Vec::new();
        if mode == "GPIO" {
            flags.push("PAD_FUNC(GPIO)".to_string());
        } else if mode.starts_with("NF") {
            flags.push(format!("PAD_FUNC({mode})"));
        } else {
            flags.push("PAD_FUNC(GPIO)".to_string());
        }
        flags.push(format!("PAD_RESET({reset})"));
        if mode == "GPIO" {
            if direction == "OUTPUT" {
                flags.push("PAD_BUF(RX_DISABLE)".to_string());
                if output_value == 1 {
                    flags.push("1".to_string());
                }
            } else {
                flags.push("PAD_BUF(TX_DISABLE)".to_string());
            }
        }
        if let Some(hex) = pad.dw0.strip_prefix("0x") {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                if v & (1 << 27) != 0 {
                    flags.push("PAD_CFG0_NAFVWE_ENABLE".to_string());
                }
            }
        }
        return format!("_PAD_CFG_STRUCT({pad_name}, {}, 0)", flags.join(" | "));
    }
    if mode == "GPIO" {
        if direction == "OUTPUT" {
            return format!("PAD_CFG_GPO({pad_name}, {output_value}, {reset})");
        } else if direction == "INPUT" {
            return match interrupt {
                "APIC" => format!("PAD_CFG_GPI_APIC_LOW({pad_name}, {term}, {reset})"),
                "SCI" => format!(
                    "PAD_CFG_GPI_SCI({pad_name}, {term}, {reset}, EDGE_SINGLE, INVERT)"
                ),
                "SMI" => format!(
                    "PAD_CFG_GPI_SMI({pad_name}, {term}, {reset}, EDGE_SINGLE, INVERT)"
                ),
                _ => format!("PAD_CFG_GPI_TRIG_OWN({pad_name}, {term}, {reset}, OFF, ACPI)"),
            };
        } else {
            return format!("PAD_CFG_GPI_TRIG_OWN({pad_name}, {term}, {reset}, OFF, ACPI)");
        }
    }
    if mode.starts_with("NF") && mode.len() == 3 {
        return format!("PAD_CFG_NF({pad_name}, {term}, {reset}, {mode})");
    }
    format!("PAD_NC({pad_name}, {term})")
}

pub fn generate_coreboot_header(pads: &[AlderLakePad]) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("/* SPDX-License-Identifier: GPL-2.0-only */".to_string());
    lines.push(String::new());
    lines.push("/* Generated by bios2gpio tool */".to_string());
    lines.push(String::new());
    lines.push("#include <soc/gpio.h>".to_string());
    lines.push(String::new());
    lines.push("static const struct pad_config gpio_table[] = {".to_string());
    let mut current_group: Option<String> = None;
    for pad in pads {
        if current_group.as_deref() != Some(pad.group.as_str()) {
            if current_group.is_some() {
                lines.push(String::new());
            }
            lines.push(format!("\t/* ------- GPIO Group {} ------- */", pad.group));
            lines.push(String::new());
            current_group = Some(pad.group.clone());
        }
        let macro_str = generate_pad_macro(pad);
        lines.push(format!("\t/* {} - {} */", pad.name, pad.mode));
        lines.push(format!("\t{macro_str},"));
    }
    lines.push("};".to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn scan_alderlake_region(
    data: &[u8],
    file: Option<&str>,
    rejected: &mut RejectedStats,
) -> Vec<DetectedGpioTable> {
    let mut tables = scan_for_tables_alderlake_stats(data, 10, rejected);
    if let Some(path) = file {
        for t in &mut tables {
            t.file = Some(path.to_string());
        }
    }
    filter_best_tables(tables)
}

pub fn scan_alderlake(data: &[u8], path_hint: Option<&str>) -> AlderLakeGpioReport {
    let scan = scan_firmware(data);
    scan_alderlake_with_firmware(data, &scan, path_hint)
}

pub fn scan_alderlake_with_firmware(
    data: &[u8],
    scan: &FirmwareScan,
    path_hint: Option<&str>,
) -> AlderLakeGpioReport {
    let mut rejected = RejectedStats::default();
    let mut best = scan_alderlake_region(data, path_hint, &mut rejected);

    // Also scan decompressed UEFI modules and payloads, since many vendor
    // images keep pad tables inside compressed FFS sections rather than the
    // outer ROM.
    let mut modules_scanned = 0usize;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut consider = |bytes: &[u8], path: &str, best: &mut Vec<DetectedGpioTable>| {
        // Cheap content fingerprint to avoid rescanning identical blobs.
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        let sample_len = bytes.len().min(4096);
        for &b in &bytes[..sample_len] {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        h ^= (bytes.len() as u64).rotate_left(32);
        if !seen.insert(h) {
            return;
        }
        modules_scanned += 1;
        let found = scan_alderlake_region(bytes, Some(path), &mut rejected);
        for t in found {
            let dup = best.iter().any(|b| {
                b.offset == t.offset
                    && b.entry_size == t.entry_size
                    && b.entry_count == t.entry_count
                    && b.file == t.file
            });
            if !dup {
                best.push(t);
            }
        }
    };
    for m in scan.executable_modules.iter().take(200) {
        consider(&m.bytes, &m.logical_path, &mut best);
    }
    for p in scan.payloads.iter().take(64) {
        consider(&p.bytes, &p.logical_path, &mut best);
    }
    best.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal))
    });

    let parsed = parse_alderlake_tables(&best);
    let merged = merge_alderlake_tables(&parsed);
    let header = generate_coreboot_header(&merged);
    let mut limitations = Vec::new();
    if rejected.total > 0 {
        limitations.push(format!(
            "{} raw candidate(s) were rejected by Alder Lake hardware validation (signature={}, fixed={}, vgpio={}); rejected data failed pull/IOStandby/reserved-bit, ASCII/code-table or macro-plausibility checks.",
            rejected.total, rejected.signature, rejected.fixed, rejected.vgpio
        ));
    }
    if parsed.is_empty() {
        limitations.push(
            "No hardware-verified Alder Lake GPIO pad configuration tables were detected in the raw image or extracted UEFI modules/payloads."
                .to_string(),
        );
    }
    AlderLakeGpioReport {
        platform: "alderlake",
        modules_scanned,
        rejected_candidates: rejected.total,
        tables: parsed,
        merged_pads: merged,
        coreboot_header: header,
        limitations,
    }
}

// ============================================================================
// AMD SB800 / SB850 (generic MMIO + AGESA table scanner, no Ghidra)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AmdMmioAccess {
    pub module: String,
    pub function: String,
    pub instruction_ip: String,
    pub address: String,
    pub block: String,
    pub block_name: &'static str,
    pub offset: String,
    pub width: u8,
    pub access: &'static str,
    pub value: Option<u32>,
    pub value_mask: Option<u32>,
    pub base_register: Option<String>,
    pub index_register: Option<String>,
    pub displacement: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmdHelperCall {
    pub module: String,
    pub function: String,
    pub call_ip: String,
    pub target: String,
    pub ecx_address: Option<String>,
    pub edx_width: Option<u32>,
    pub r8_mask: Option<u32>,
    pub r9_or: Option<u32>,
    pub value: Option<u32>,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgesaTable {
    pub kind: &'static str,
    pub offset: usize,
    pub entry_size: usize,
    pub entry_count: usize,
    pub entries: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmdGpioReport {
    pub platform: &'static str,
    pub modules_scanned: usize,
    pub decoded_instructions: usize,
    pub acpi_mmio_constants: Vec<String>,
    /// Legacy GPIO block 0x100 (old-style GPIO configuration registers).
    pub gpio_pins: Vec<AmdPinSummary>,
    /// IOMUX block 0xD00; legacy SB800 mapping when no banked/remote GPIO
    /// accesses were seen, byte-indexed pin=offset for banked SoCs.
    pub iomux_pins: Vec<AmdPinSummary>,
    /// Banked GPIO configuration registers: `gpio0` (0x1500), `gpio_bank1`
    /// (0x1600), `gpio_bank2` (0x1700), `gpio_bank3` (0x1800).
    pub banked_gpio_pins: Vec<AmdPinSummary>,
    /// Remote GPIO block 0x1200: DWORD control registers (offsets < 0xC0 ->
    /// pin=256+offset/4) and byte MUX registers (offsets >= 0xC0 ->
    /// pin=256+offset-0xC0).
    pub remote_gpio_pins: Vec<AmdPinSummary>,
    pub smi_registers: Vec<AmdBlockOffsetSummary>,
    pub mmio_accesses: Vec<AmdMmioAccess>,
    pub helper_calls: Vec<AmdHelperCall>,
    pub agesa_tables: Vec<AgesaTable>,
    pub apcb_blocks: Vec<AmdApcbBlock>,
    pub blocks: BTreeMap<String, usize>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmdPinSummary {
    pub pin: usize,
    pub offset: String,
    pub accesses: usize,
    pub writes: usize,
    pub helper_rmw: usize,
}

/// Raw register-offset summary for blocks whose offsets are not GPIO pins
/// (e.g. the SMI block: SciMap/status/enable registers).
#[derive(Debug, Clone, Serialize)]
pub struct AmdBlockOffsetSummary {
    pub offset: String,
    pub accesses: usize,
    pub writes: usize,
    pub helper_calls: usize,
}

pub const AMD_ACPI_MMIO_BASE: u64 = 0xFED8_0000;

fn amd_block_name(block: u8) -> &'static str {
    match block {
        0x00 => "sb_cfg",
        0x01 => "gpio",
        0x02 => "smi",
        0x03 => "pmio",
        0x04 => "pmio2",
        0x05 => "bios_ram",
        0x06 => "cmos_ram",
        0x07 => "cmos",
        0x08 => "acpi",
        0x09 => "asf",
        0x0A => "smbus",
        0x0B => "watchdog",
        0x0C => "hpet",
        0x0D => "iomux",
        0x0E => "misc",
        0x10 => "serial_debug",
        0x12 => "remote_gpio",
        0x14 => "dpvga",
        0x15 => "gpio0",
        0x16 => "gpio_bank1",
        0x17 => "gpio_bank2",
        0x18 => "gpio_bank3",
        0x1C => "xhci_pm",
        0x1D => "acdctmr",
        0x1E => "aoac",
        _ => "unknown",
    }
}

/// Decode a SB800-style GPIO/IOMUX register offset into a logical pin id,
/// following the mapping in `SB800.h` (coreboot vendorcode):
/// `0x00..=0x43` -> 0..67, `0x60..=0x77` -> 128..150 (GEVENT 0..22),
/// `0xA0..=0xF4` -> 160..244 (SB_GPIO_REG160..228).
fn amd_pin_from_offset(offset: u8) -> Option<usize> {
    if offset <= 0x43 {
        Some(offset as usize)
    } else if (0x60..=0x77).contains(&offset) {
        Some(128 + (offset - 0x60) as usize)
    } else if (0xA0..=0xF4).contains(&offset) {
        Some(160 + (offset - 0xA0) as usize)
    } else {
        None
    }
}

fn is_amd_mmio(addr: u64) -> bool {
    (AMD_ACPI_MMIO_BASE..AMD_ACPI_MMIO_BASE + 0x1_0000).contains(&addr)
}

fn amd_base_block(addr: u64) -> Option<(u8, u8)> {
    if !is_amd_mmio(addr) {
        return None;
    }
    let rel = (addr - AMD_ACPI_MMIO_BASE) as u16;
    let block = ((rel >> 8) & 0xFF) as u8;
    let offset = (rel & 0xFF) as u8;
    Some((block, offset))
}

#[derive(Debug, Clone, Copy)]
enum RegValue {
    Concrete(u64),
    StackOffset(i64),
}

fn reg64(reg: Register) -> Option<Register> {
    if !reg.is_gpr() {
        return None;
    }
    // GPR canonical key: 32-bit name (RAX/EAX/AX/AL -> EAX). Consistent across widths.
    Some(reg.full_register())
}

fn gp64_write(reg: Register, val: u64, regs: &mut HashMap<Register, RegValue>, width: usize) {
    if let Some(full) = reg64(reg) {
        let masked = match width {
            1 => (regs.get(&full).map(|v| match v {
                RegValue::Concrete(x) => x & !0xFF | (val & 0xFF),
                RegValue::StackOffset(_) => val & 0xFF,
            })).unwrap_or(val & 0xFF),
            2 => val & 0xFFFF,
            _ => val & 0xFFFF_FFFF,
        };
        regs.insert(full, RegValue::Concrete(masked));
    }
}

fn get_reg(reg: Register, regs: &HashMap<Register, RegValue>) -> Option<RegValue> {
    reg64(reg).and_then(|full| regs.get(&full).copied())
}

fn get_reg_u32(reg: Register, regs: &HashMap<Register, RegValue>) -> Option<u32> {
    match get_reg(reg, regs) {
        Some(RegValue::Concrete(v)) => Some((v & 0xFFFF_FFFF) as u32),
        _ => None,
    }
}

fn get_reg_addr(reg: Register, regs: &HashMap<Register, RegValue>) -> Option<u64> {
    match get_reg(reg, regs) {
        Some(RegValue::Concrete(v)) => Some(v & 0xFFFF_FFFF),
        _ => None,
    }
}

fn effective_address(
    base: Register,
    index: Register,
    scale: u32,
    displacement: u64,
    info_mem: Option<&iced_x86::UsedMemory>,
    regs: &HashMap<Register, RegValue>,
    ip: u64,
    next_ip: u64,
) -> Option<(u64, Option<String>, Option<String>)> {
    // RIP-relative is never ACPI MMIO.
    if base == Register::RIP {
        return None;
    }
    let mut addr = displacement;
    let mut base_name: Option<String> = None;
    let mut index_name: Option<String> = None;
    if base != Register::None {
        match get_reg(base, regs) {
            Some(RegValue::Concrete(v)) => {
                addr = addr.wrapping_add(v);
                base_name = Some(format!("{:?}", base.full_register()));
            }
            _ => return None,
        }
    }
    if index != Register::None {
        match get_reg(index, regs) {
            Some(RegValue::Concrete(v)) => {
                addr = addr.wrapping_add(v.wrapping_mul(scale as u64));
                index_name = Some(format!("{:?}", index.full_register()));
            }
            _ => {
                // Indexed access with unknown dynamic index (e.g.
                // `[rax*4 + 0xfed81500]` where rax is a pin number). When
                // there is no base register and the displacement itself lies
                // in the AMD ACPI MMIO window, record the base displacement
                // and keep the index register name so the access is not lost.
                if base == Register::None && is_amd_mmio(addr & 0xFFFF_FFFF) {
                    index_name = Some(format!("{:?}", index.full_register()));
                } else {
                    return None;
                }
            }
        }
    }
    let _ = (info_mem, ip, next_ip);
    Some((addr & 0xFFFF_FFFF, base_name, index_name))
}

/// Return the memory access kind of a specific operand using iced-x86's
/// instruction info table. Called only when an instruction actually uses an
/// AMD ACPI MMIO address, so allocating the factory here is negligible.
fn operand_memory_access_kind(instr: &Instruction, opi: u32) -> Option<&'static str> {
    if instr.op_kind(opi) != OpKind::Memory || instr.mnemonic() == iced_x86::Mnemonic::Lea {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(instr);
    let access = match opi {
        0 => info.op0_access(),
        1 => info.op1_access(),
        2 => info.op2_access(),
        3 => info.op3_access(),
        _ => info.op4_access(),
    };
    match access {
        OpAccess::Read | OpAccess::CondRead => Some("read"),
        OpAccess::Write | OpAccess::CondWrite => Some("write"),
        OpAccess::ReadWrite | OpAccess::ReadCondWrite => Some("rmw"),
        _ => None,
    }
}

fn decode_module_sections(
    module_name: &str,
    bytes: &[u8],
) -> (Vec<AmdMmioAccess>, Vec<AmdHelperCall>, usize, HashSet<u64>) {
    let mut accesses = Vec::new();
    let mut helper_calls = Vec::new();
    let mut total_insns = 0usize;
    let mut constants = HashSet::new();

    let mut sections: Vec<(u64, &[u8])> = Vec::new();
    let bitness: u32;
    let pe_image_base: u64;
    if let Some(te) = parse_te_image(bytes) {
        bitness = if te.machine == 0x8664 { 64 } else { 32 };
        pe_image_base = te.image_base;
        for sec in &te.sections {
            let start = sec.raw_offset;
            let len = (sec.raw_size as usize).min(bytes.len().saturating_sub(start));
            if len == 0 {
                continue;
            }
            if sec.characteristics & 0x2000_0000 != 0 || sec.name == ".text" {
                sections.push((
                    te.image_base + sec.virtual_address as u64,
                    &bytes[start..start + len],
                ));
            }
        }
    } else if let Some((base, pe_bits, pe_sections)) = parse_pe_exec_sections(bytes) {
        pe_image_base = base;
        bitness = pe_bits;
        for (va, start, len) in pe_sections {
            sections.push((va, &bytes[start..start + len]));
        }
    } else {
        return (accesses, helper_calls, total_insns, constants);
    }

    for (section_va, code) in sections {
        // Skip entire executable section when it contains no 0xFED8xxxx
        // immediate bytes (`D8 FE` little-endian high half), which cannot
        // yield any ACPI MMIO access or constant.
        if !code.windows(2).any(|w| w == [0xD8, 0xFE]) {
            continue;
        }
        let mut decoder = Decoder::with_ip(bitness, code, section_va, DecoderOptions::NONE);
        let mut regs: HashMap<Register, RegValue> = HashMap::new();
        let mut stack_depth: i64 = 0;
        let mut stack_slots: HashMap<i64, u32> = HashMap::new();
        let mut current_fn = format!("0x{section_va:x}");
        let mut prev_padding = false;
        while decoder.can_decode() {
            let instr = decoder.decode();
            let ip = instr.ip();
            total_insns += 1;
            if instr.is_invalid() {
                continue;
            }
            if prev_padding && instr.mnemonic() != iced_x86::Mnemonic::Int3 {
                current_fn = format!("0x{ip:x}");
                regs.clear();
                stack_depth = 0;
                stack_slots.clear();
            }
            prev_padding = instr.mnemonic() == iced_x86::Mnemonic::Int3
                || instr.flow_control() == FlowControl::Return;
            let fc = instr.flow_control();

            // Track stack-relative frame for `SUB RSP`/`ADD RSP`/`PUSH`/`POP`.
            match instr.mnemonic() {
                iced_x86::Mnemonic::Push => stack_depth -= 8,
                iced_x86::Mnemonic::Pop => stack_depth += 8,
                _ => {}
            }

            // Record concrete MMIO accesses from memory operands. We avoid
            // running InstructionInfoFactory on every instruction (which
            // dominated runtime); only instructions that actually have a
            // memory operand are inspected.
            for opi in 0..instr.op_count() {
                if instr.op_kind(opi) != OpKind::Memory {
                    continue;
                }
                if instr.mnemonic() == iced_x86::Mnemonic::Lea {
                    continue; // LEA computes an address, it does not access memory.
                }
                let (mem_base, mem_index, mem_scale, mem_disp, mem_size) = (
                    instr.memory_base(),
                    instr.memory_index(),
                    instr.memory_index_scale(),
                    instr.memory_displacement64(),
                    instr.memory_size(),
                );
                let Some((addr, base_name, index_name)) = effective_address(
                    mem_base,
                    mem_index,
                    mem_scale,
                    mem_disp,
                    None,
                    &regs,
                    ip,
                    ip + instr.len() as u64,
                ) else {
                    continue;
                };
                if !is_amd_mmio(addr) {
                    continue;
                }
                let Some((block, offset)) = amd_base_block(addr) else {
                    continue;
                };
                let Some(access_kind) = operand_memory_access_kind(&instr, opi) else {
                    continue;
                };
                let width = mem_size.size() as u8;
                let mut value = None;
                // MOV [mem], imm
                for opi2 in 0..instr.op_count() {
                    if let Ok(v) = instr.try_immediate(opi2) {
                        if access_kind != "read" {
                            value = Some(v as u32);
                        }
                    }
                }
                accesses.push(AmdMmioAccess {
                    module: module_name.to_string(),
                    function: current_fn.clone(),
                    instruction_ip: format!("0x{ip:x}"),
                    address: format!("0x{addr:08x}"),
                    block: format!("0x{block:02x}"),
                    block_name: amd_block_name(block),
                    offset: format!("0x{offset:02x}"),
                    width,
                    access: access_kind,
                    value,
                    value_mask: None,
                    base_register: base_name,
                    index_register: index_name,
                    displacement: format!("0x{disp:x}", disp = mem_disp),
                    source: "direct",
                });
            }

            // Track register immediates: MOV reg, imm; XOR reg, reg; ADD/SUB/OR/AND.
            let mnem = instr.mnemonic();
            if mnem == iced_x86::Mnemonic::Mov && instr.op_count() == 2 {
                let op0 = instr.op_kind(0);
                let op1 = instr.op_kind(1);
                if let OpKind::Register = op0 {
                    let dst = instr.op_register(0);
                    if let Ok(imm) = instr.try_immediate(1) {
                        let mask = match dst.size() {
                            1 => 0xFF,
                            2 => 0xFFFF,
                            4 => 0xFFFF_FFFF,
                            _ => u64::MAX,
                        };
                        let v = imm & mask;
                        if is_amd_mmio(v) || is_amd_mmio(v & 0xFFFF_FFFF) {
                            constants.insert(v & 0xFFFF_FFFF);
                        }
                        gp64_write(dst, v, &mut regs, dst.size());
                    } else if let OpKind::Register = op1 {
                        let src = instr.op_register(1);
                        let val = match get_reg(src, &regs) {
                            Some(RegValue::Concrete(v)) => RegValue::Concrete(match dst.size() {
                                1 => v & 0xFF,
                                2 => v & 0xFFFF,
                                _ => v & 0xFFFF_FFFF,
                            }),
                            Some(RegValue::StackOffset(off)) => RegValue::StackOffset(off),
                            None => {
                                if let Some(full) = reg64(dst) {
                                    regs.remove(&full);
                                }
                                continue;
                            }
                        };
                        if let Some(full) = reg64(dst) {
                            regs.insert(full, val);
                        }
                    } else if let OpKind::Memory = op1 {
                        // Memory load without concrete address: clobber destination.
                        if let Some(full) = reg64(dst) {
                            regs.remove(&full);
                        }
                    }
                } else if let OpKind::Memory = op0 {
                    // MOV [mem], imm/reg: if [rsp+disp], record stack slot.
                    if instr.memory_base() == Register::RSP {
                        let disp = instr.memory_displacement64() as i64;
                        let slot = stack_depth + disp;
                        if let Ok(imm) = instr.try_immediate(1) {
                            stack_slots.insert(slot, (imm & 0xFFFF_FFFF) as u32);
                        } else if let OpKind::Register = op1 {
                            if let Some(RegValue::Concrete(v)) = get_reg(instr.op_register(1), &regs) {
                                stack_slots.insert(slot, (v & 0xFFFF_FFFF) as u32);
                            } else {
                                stack_slots.remove(&slot);
                            }
                        } else {
                            stack_slots.remove(&slot);
                        }
                    }
                }
            } else if mnem == iced_x86::Mnemonic::Xor && instr.op_count() == 2 {
                if let (OpKind::Register, OpKind::Register) = (instr.op_kind(0), instr.op_kind(1)) {
                    let a = instr.op_register(0);
                    let b = instr.op_register(1);
                    if reg64(a) == reg64(b) {
                        gp64_write(a, 0, &mut regs, a.size());
                    }
                }
            } else if mnem == iced_x86::Mnemonic::Add || mnem == iced_x86::Mnemonic::Sub {
                if instr.op_count() == 2 {
                    if let OpKind::Register = instr.op_kind(0) {
                        let dst = instr.op_register(0);
                        if dst == Register::RSP || dst == Register::ESP {
                            if let Ok(imm) = instr.try_immediate(1) {
                                if mnem == iced_x86::Mnemonic::Sub {
                                    stack_depth -= imm as i64;
                                } else {
                                    stack_depth += imm as i64;
                                }
                            }
                        } else if let Some(RegValue::Concrete(v)) = get_reg(dst, &regs) {
                            if let Ok(imm) = instr.try_immediate(1) {
                                let nv = if mnem == iced_x86::Mnemonic::Add {
                                    v.wrapping_add(imm)
                                } else {
                                    v.wrapping_sub(imm)
                                };
                                gp64_write(dst, nv, &mut regs, dst.size());
                            }
                        }
                    }
                }
            } else if (mnem == iced_x86::Mnemonic::Or || mnem == iced_x86::Mnemonic::And)
                && instr.op_count() == 2
            {
                if let OpKind::Register = instr.op_kind(0) {
                    let dst = instr.op_register(0);
                    if let (Some(RegValue::Concrete(v)), Ok(imm)) =
                        (get_reg(dst, &regs), instr.try_immediate(1))
                    {
                        let nv = if mnem == iced_x86::Mnemonic::Or {
                            v | imm
                        } else {
                            v & imm
                        };
                        if is_amd_mmio(nv & 0xFFFF_FFFF) {
                            constants.insert(nv & 0xFFFF_FFFF);
                        }
                        gp64_write(dst, nv, &mut regs, dst.size());
                    }
                }
            } else if mnem == iced_x86::Mnemonic::Lea && instr.op_count() == 2 {
                if let (OpKind::Register, OpKind::Memory) =
                    (instr.op_kind(0), instr.op_kind(1))
                {
                    let dst = instr.op_register(0);
                    let base = instr.memory_base();
                    let index = instr.memory_index();
                    let scale = instr.memory_index_scale();
                    let disp = instr.memory_displacement64();
                    if base == Register::RSP {
                        let slot = stack_depth + disp as i64;
                        if index == Register::None {
                            if let Some(full) = reg64(dst) {
                                regs.insert(full, RegValue::StackOffset(slot));
                            }
                        } else if let Some(full) = reg64(dst) {
                            regs.remove(&full);
                        }
                    } else if base == Register::RIP && index == Register::None {
                        let v = ip
                            .wrapping_add(instr.len() as u64)
                            .wrapping_add(instr.memory_displacement64());
                        let _ = (pe_image_base, scale);
                        if let Some(full) = reg64(dst) {
                            regs.insert(full, RegValue::Concrete(v));
                        }
                    } else if let Some(full) = reg64(dst) {
                        regs.remove(&full);
                    }
                }
            } else if let OpKind::Register = instr.op_kind(0) {
                // Conservative clobber for other instructions that write a GPR.
                // Without InstructionInfoFactory we approximate write access:
                // most x86 instructions with a register first operand write it
                // (MOV/ADD/SUB/OR/AND/XOR/POP/LEA/... were handled above; we
                // only reach here for instructions not matched above).
                let dst = instr.op_register(0);
                if let Some(full) = reg64(dst) {
                    if !matches!(instr.op_kind(0), OpKind::Memory) && fc != FlowControl::Call {
                        // Conditional branches are not reached (no register op0).
                        // Do not clobber on pure compare/test/cmp-like opcodes.
                        let mnem_c = instr.mnemonic();
                        let is_cmp = matches!(
                            mnem_c,
                            iced_x86::Mnemonic::Cmp
                                | iced_x86::Mnemonic::Test
                                | iced_x86::Mnemonic::Cmpxchg
                                | iced_x86::Mnemonic::Bt
                                | iced_x86::Mnemonic::Push
                                | iced_x86::Mnemonic::Call
                        );
                        if !is_cmp {
                            regs.remove(&full);
                        }
                    }
                }
            }

            // Direct CALL/JMP helper tracking: capture ECX/EDX/R8/R9 before clobber.
            if matches!(fc, FlowControl::Call | FlowControl::UnconditionalBranch) {
                let target = instr.near_branch_target();
                let is_direct = matches!(instr.op_kind(0), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
                if is_direct && target != 0 {
                    let ecx = get_reg_addr(Register::RCX, &regs);
                    let edx = get_reg_u32(Register::RDX, &regs);
                    let r8 = get_reg_u32(Register::R8, &regs);
                    let r9 = get_reg_u32(Register::R9, &regs);
                    if let Some(addr) = ecx {
                        if is_amd_mmio(addr) {
                            let width = (edx.unwrap_or(0) & 0x7F) as u8;
                            let s3 = edx.unwrap_or(0) & 0x80 != 0;
                            let is_rmw = r8.is_some() || r9.is_some();
                            let mut value = None;
                            if let Some(r9) = r9 {
                                value = Some(r9);
                            }
                            if fc == FlowControl::Call {
                                let kind = if is_rmw {
                                    if r9.is_some() {
                                        "rmw_mask_or"
                                    } else {
                                        "rmw_and"
                                    }
                                } else {
                                    "write_or_read"
                                };
                                helper_calls.push(AmdHelperCall {
                                    module: module_name.to_string(),
                                    function: current_fn.clone(),
                                    call_ip: format!("0x{ip:x}"),
                                    target: format!("0x{target:x}"),
                                    ecx_address: Some(format!("0x{addr:08x}")),
                                    edx_width: Some(edx.unwrap_or(0) & 0xFF),
                                    r8_mask: r8.map(|v| v & 0xFFFF_FFFF),
                                    r9_or: r9.map(|v| v & 0xFFFF_FFFF),
                                    value,
                                    kind,
                                });
                            }
                            // A stack-slot pointer in R8/R9 with known contents becomes value.
                            let _ = s3;
                            if let Some((block, offset)) = amd_base_block(addr) {
                                accesses.push(AmdMmioAccess {
                                    module: module_name.to_string(),
                                    function: current_fn.clone(),
                                    instruction_ip: format!("0x{ip:x}"),
                                    address: format!("0x{addr:08x}"),
                                    block: format!("0x{block:02x}"),
                                    block_name: amd_block_name(block),
                                    offset: format!("0x{offset:02x}"),
                                    width,
                                    access: if is_rmw { "rmw" } else { "write" },
                                    value,
                                    value_mask: r8.map(|v| v & 0xFFFF_FFFF),
                                    base_register: None,
                                    index_register: None,
                                    displacement: "0x0".to_string(),
                                    source: "helper_call",
                                });
                            }
                        }
                    }
                    // Also track stack-slot values passed via R8 when calling write helpers.
                    if let Some(RegValue::StackOffset(off)) = get_reg(Register::R8, &regs) {
                        let val = stack_slots.get(&off).copied();
                        if fc == FlowControl::Call {
                            // If ECX is an MMIO address and R8 is stack ptr, record value.
                            if let Some(addr) = get_reg_addr(Register::RCX, &regs) {
                                if is_amd_mmio(addr) {
                                    let width = (edx.unwrap_or(0) & 0x7F) as u8;
                                    if let Some((block, offset)) = amd_base_block(addr) {
                                        if let Some(last) = accesses.last_mut() {
                                            if last.address == format!("0x{addr:08x}") {
                                                last.value = val;
                                            }
                                        }
                                        if let Some(hc) = helper_calls.last_mut() {
                                            if hc.call_ip == format!("0x{ip:x}") {
                                                hc.value = val;
                                            }
                                        }
                                        let _ = (block, offset, width);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Reset tracked registers at basic block boundaries.
            if matches!(
                fc,
                FlowControl::UnconditionalBranch
                    | FlowControl::Return
                    | FlowControl::ConditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::IndirectCall
            ) || matches!(fc, FlowControl::Call)
            {
                if fc != FlowControl::ConditionalBranch {
                    // Keep RSP-implicit tracking but drop caller-saved regs.
                    if fc == FlowControl::Call || fc == FlowControl::IndirectCall {
                        for r in [Register::RAX, Register::RCX, Register::RDX, Register::R8, Register::R9, Register::R10, Register::R11] {
                            if let Some(full) = reg64(r) {
                                regs.remove(&full);
                            }
                        }
                    }
                    stack_slots.clear();
                    if fc != FlowControl::ConditionalBranch {
                        // Drop non-RSP registers at hard control flow boundaries.
                        let esp_key = reg64(Register::RSP);
                        regs.retain(|k, _| Some(*k) == esp_key);
                    }
                    if fc == FlowControl::Return {
                        stack_depth = 0;
                    }
                }
            }
        }
    }
    (accesses, helper_calls, total_insns, constants)
}

fn scan_agesa_tables(data: &[u8]) -> Vec<AgesaTable> {
    let mut tables = Vec::new();
    let len = data.len();

    // 1. 4-byte ACPI_REG_WRITE table: header 00 00 B0 AC, entries while MmioBase < 0x1D.
    let mut pos = 0usize;
    while pos + 8 <= len {
        if data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 0xB0 && data[pos + 3] == 0xAC {
            let mut p = pos + 4;
            let mut raw: Vec<(u8, u8, u8, u8)> = Vec::new();
            while p + 4 <= len && data[p + 1] < 0x1D && raw.len() < 4096 {
                raw.push((data[p], data[p + 1], data[p + 2], data[p + 3]));
                p += 4;
            }
            if raw.len() == 4096 {
                // Suspiciously long run of candidate records: skip it to keep
                // the scan linear instead of re-walking from every offset.
                pos = p;
                continue;
            }
            let nontrivial = raw.iter().any(|&(r, _b, and, or)| r != 0 || and != 0 || or != 0);
            if raw.len() >= 2 && nontrivial {
                let entries = raw
                    .iter()
                    .map(|&(r, b, and, or)| {
                        serde_json::json!({
                            "mmio_reg": format!("0x{r:02x}"),
                            "mmio_base": format!("0x{b:02x}"),
                            "data_and_mask": format!("0x{and:02x}"),
                            "data_or_mask": format!("0x{or:02x}"),
                        })
                    })
                    .collect::<Vec<_>>();
                let count = entries.len();
                tables.push(AgesaTable {
                    kind: "acpi_reg_write",
                    offset: pos,
                    entry_size: 4,
                    entry_count: count,
                    entries,
                });
                pos = p;
                continue;
            }
            if !raw.is_empty() {
                pos = p;
                continue;
            }
        }
        pos += 1;
    }

    // 2. 3-byte GPIO_CONTROL tables: valid pin, function 0..=3, terminated by 0xFF pin.
    // Precompute capped run lengths so long zero-filled/noise stretches cannot
    // trigger quadratic re-walks from every offset.
    let valid_pin = |p: u8| p <= 67 || (128..=150).contains(&p) || (160..=228).contains(&p);
    let mut run3 = vec![0u16; len];
    for p in (0..len.saturating_sub(2)).rev() {
        if data[p] != 0xFF && valid_pin(data[p]) && data[p + 1] <= 3 {
            let next = if p + 3 < len { run3[p + 3] as usize } else { 0 };
            run3[p] = (1 + next).min(400) as u16;
        }
    }
    let mut pos = 0usize;
    while pos + 3 * 5 + 3 <= len {
        let run = run3[pos] as usize;
        if run >= 5 {
            let term = pos + 3 * run;
            if term + 3 <= len && data[term] == 0xFF {
                let mut distinct = [false; 256];
                let mut distinct_count = 0usize;
                let mut any_cfg = false;
                let mut any_func = false;
                for i in 0..run {
                    let p = pos + 3 * i;
                    let pin = data[p];
                    if !distinct[pin as usize] {
                        distinct[pin as usize] = true;
                        distinct_count += 1;
                    }
                    if data[p + 2] != 0 {
                        any_cfg = true;
                    }
                    if data[p + 1] != 0 {
                        any_func = true;
                    }
                }
                // Random 5-byte runs pass the per-byte filter often enough
                // that legacy Intel ROMs produced false gpio_control_3byte
                // hits. Require a genuine table shape: >= 6 distinct pins.
                // Real RS780/SB800 8-pin tables are unsorted and use only
                // function 0/1, so do not require ordering or high functions.
                if distinct_count == run && run >= 6 && (any_cfg || any_func) {
                    let entries = (0..run)
                        .map(|i| {
                            let p = pos + 3 * i;
                            serde_json::json!({
                                "gpio_pin": data[p],
                                "pin_function": data[p + 1],
                                "cfg_byte": format!("0x{:02x}", data[p + 2]),
                            })
                        })
                        .collect::<Vec<_>>();
                    let count = entries.len();
                    tables.push(AgesaTable {
                        kind: "gpio_control_3byte",
                        offset: pos,
                        entry_size: 3,
                        entry_count: count,
                        entries,
                    });
                    pos = term + 3;
                    continue;
                }
            }
        }
        pos += 1;
    }

    // 3. 2-byte SCI_MAP_CONTROL tables: InputPin 0x40..0x7F, GpeMap < 0x20, terminated by 0xFF.
    let mut run2 = vec![0u16; len];
    for p in (0..len.saturating_sub(1)).rev() {
        if data[p] != 0xFF && (0x40..=0x7F).contains(&data[p]) && data[p + 1] < 0x20 {
            let next = if p + 2 < len { run2[p + 2] as usize } else { 0 };
            run2[p] = (1 + next).min(256) as u16;
        }
    }
    let mut pos = 0usize;
    while pos + 2 * 4 + 2 <= len {
        let run = run2[pos] as usize;
        if run >= 4 {
            let term = pos + 2 * run;
            if term + 2 <= len && data[term] == 0xFF {
                let mut distinct = [false; 256];
                let mut distinct_count = 0usize;
                let mut any_gpe = false;
                for i in 0..run {
                    let p = pos + 2 * i;
                    if !distinct[data[p] as usize] {
                        distinct[data[p] as usize] = true;
                        distinct_count += 1;
                    }
                    if data[p + 1] != 0 {
                        any_gpe = true;
                    }
                }
                if distinct_count == run && any_gpe {
                    let entries = (0..run)
                        .map(|i| {
                            let p = pos + 2 * i;
                            serde_json::json!({
                                "input_pin": format!("0x{:02x}", data[p]),
                                "gpe_map": format!("0x{:02x}", data[p + 1]),
                            })
                        })
                        .collect::<Vec<_>>();
                    let count = entries.len();
                    tables.push(AgesaTable {
                        kind: "sci_map_control_2byte",
                        offset: pos,
                        entry_size: 2,
                        entry_count: count,
                        entries,
                    });
                    pos = term + 2;
                    continue;
                }
            }
        }
        pos += 1;
    }
    tables
}

fn collect_pin_summaries(
    accesses: &[AmdMmioAccess],
    helper_calls: &[AmdHelperCall],
    target_block: &str,
) -> Vec<AmdPinSummary> {
    collect_pin_summaries_with(accesses, helper_calls, target_block, |off| {
        amd_pin_from_offset(off)
    })
}

fn collect_pin_summaries_with<F: Fn(u8) -> Option<usize>>(
    accesses: &[AmdMmioAccess],
    helper_calls: &[AmdHelperCall],
    target_block: &str,
    map_offset: F,
) -> Vec<AmdPinSummary> {
    let mut map: BTreeMap<usize, (usize, usize, usize, u8)> = BTreeMap::new();
    for acc in accesses.iter().filter(|a| a.block_name == target_block) {
        if let Ok(off) = u8::from_str_radix(acc.offset.trim_start_matches("0x"), 16) {
            if let Some(pin) = map_offset(off) {
                let e = map.entry(pin).or_insert((0, 0, 0, off));
                e.0 += 1;
                if acc.access == "write" || acc.access == "rmw" {
                    e.1 += 1;
                }
            }
        }
    }
    for hc in helper_calls {
        if let Some(addr) = hc.ecx_address.as_ref() {
            if let Ok(v) = u64::from_str_radix(addr.trim_start_matches("0x"), 16) {
                if let Some((block, off)) = amd_base_block(v) {
                    if amd_block_name(block) == target_block {
                        if let Some(pin) = map_offset(off) {
                            let e = map.entry(pin).or_insert((0, 0, 0, off));
                            e.0 += 1;
                            e.2 += 1;
                        }
                    }
                }
            }
        }
    }
    map.into_iter()
        .map(|(pin, (accesses, writes, rmw, off))| AmdPinSummary {
            pin,
            offset: format!("0x{:02x}", off),
            accesses,
            writes,
            helper_rmw: rmw,
        })
        .collect()
}

fn collect_block_offsets(
    accesses: &[AmdMmioAccess],
    helper_calls: &[AmdHelperCall],
    target_block: &str,
) -> Vec<AmdBlockOffsetSummary> {
    let mut map: BTreeMap<u8, (usize, usize, usize)> = BTreeMap::new();
    for acc in accesses.iter().filter(|a| a.block_name == target_block) {
        if let Ok(off) = u8::from_str_radix(acc.offset.trim_start_matches("0x"), 16) {
            let e = map.entry(off).or_insert((0, 0, 0));
            e.0 += 1;
            if acc.access == "write" || acc.access == "rmw" {
                e.1 += 1;
            }
        }
    }
    for hc in helper_calls {
        if let Some(addr) = hc.ecx_address.as_ref() {
            if let Ok(v) = u64::from_str_radix(addr.trim_start_matches("0x"), 16) {
                if let Some((block, off)) = amd_base_block(v) {
                    if amd_block_name(block) == target_block {
                        let e = map.entry(off).or_insert((0, 0, 0));
                        e.0 += 1;
                        e.2 += 1;
                    }
                }
            }
        }
    }
    map.into_iter()
        .map(|(off, (accesses, writes, helper_calls))| AmdBlockOffsetSummary {
            offset: format!("0x{:02x}", off),
            accesses,
            writes,
            helper_calls,
        })
        .collect()
}

/// Lightweight PE header parser returning `(image_base, bitness, code_sections)`
/// without goblin's RVA/import/dynamic-relocation work. Only executable
/// sections (`IMAGE_SCN_MEM_EXECUTE` or `.text`) are returned.
fn parse_pe_exec_sections(bytes: &[u8]) -> Option<(u64, u32, Vec<(u64, usize, usize)>)> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let _machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    let opt_off = pe_off + 24;
    if opt_off + opt_size > bytes.len() || opt_size < 2 {
        return None;
    }
    let magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    let (bitness, image_base) = match magic {
        0x20B if opt_size >= 32 => (
            64u32,
            u64::from_le_bytes([
                bytes[opt_off + 24],
                bytes[opt_off + 25],
                bytes[opt_off + 26],
                bytes[opt_off + 27],
                bytes[opt_off + 28],
                bytes[opt_off + 29],
                bytes[opt_off + 30],
                bytes[opt_off + 31],
            ]),
        ),
        0x10B if opt_size >= 32 => (
            32u32,
            u32::from_le_bytes([
                bytes[opt_off + 28],
                bytes[opt_off + 29],
                bytes[opt_off + 30],
                bytes[opt_off + 31],
            ]) as u64,
        ),
        _ => return None,
    };
    let sec_table = opt_off + opt_size;
    let mut sections = Vec::new();
    for i in 0..num_sections {
        let o = sec_table + i * 40;
        if o + 40 > bytes.len() {
            break;
        }
        let name = &bytes[o..o + 8];
        let name_end = name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = &name[..name_end];
        let virtual_address = u32::from_le_bytes([bytes[o + 12], bytes[o + 13], bytes[o + 14], bytes[o + 15]]);
        let raw_size = u32::from_le_bytes([bytes[o + 16], bytes[o + 17], bytes[o + 18], bytes[o + 19]]);
        let raw_ptr = u32::from_le_bytes([bytes[o + 20], bytes[o + 21], bytes[o + 22], bytes[o + 23]]);
        let chars = u32::from_le_bytes([bytes[o + 36], bytes[o + 37], bytes[o + 38], bytes[o + 39]]);
        let is_exec = chars & 0x2000_0000 != 0 || name == b".text";
        if !is_exec {
            continue;
        }
        let start = raw_ptr as usize;
        let len = (raw_size as usize).min(bytes.len().saturating_sub(start));
        if len > 0 {
            sections.push((image_base + virtual_address as u64, start, len));
        }
    }
    Some((image_base, bitness, sections))
}

fn executable_sections_contain_mmio_bytes(bytes: &[u8]) -> bool {
    let mut any = false;
    if let Some(te) = parse_te_image(bytes) {
        for sec in &te.sections {
            let start = sec.raw_offset;
            let len = (sec.raw_size as usize).min(bytes.len().saturating_sub(start));
            if len == 0 {
                continue;
            }
            if sec.characteristics & 0x2000_0000 != 0 || sec.name == ".text" {
                any = true;
                if bytes[start..start + len].windows(2).any(|w| w == [0xD8, 0xFE]) {
                    return true;
                }
            }
        }
        if any {
            return false;
        }
    } else if let Some((_, _, sections)) = parse_pe_exec_sections(bytes) {
        for &(_, start, len) in &sections {
            any = true;
            if bytes[start..start + len].windows(2).any(|w| w == [0xD8, 0xFE]) {
                return true;
            }
        }
        if any {
            return false;
        }
    }
    bytes.windows(2).any(|w| w == [0xD8, 0xFE])
}

/// Generic AMD APCB v2/v3 container parser.
///
/// APCB headers are `APCB` + u16 version (`0x20` v2 or `0x80` v3) + u16 header
/// size (`0x20` / `0x30`) + u32 total size. After the header, sub-blocks are
/// `[4-byte ASCII tag][u16 group_id][u16 header_size][u32 flags][u32 size]`
/// followed by `size - header_size` bytes of payload. `BCBA` blocks are thin
/// wrappers whose payload begins directly with the next sub-block tag (`MEMG`,
/// `TOKN`, ...). `TOKN` blocks carry a sequence of token entries
/// `[u16 gid][u16 type][u16 size][u16 flags]` + `size - 8` payload bytes.
///
/// The parser reports literals only; it does not claim to decode proprietary
/// AGESA token semantics into `soc_amd_gpio` rows.
#[derive(Debug, Clone, Serialize)]
pub struct AmdApcbBlock {
    pub offset: usize,
    pub version: &'static str,
    pub version_raw: String,
    pub total_size: usize,
    pub header_size: usize,
    pub tag: String,
    pub group_id: String,
    pub flags: u32,
    pub size: usize,
    pub tokn_entries: Vec<AmdApcbToknEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AmdApcbToknEntry {
    pub offset: usize,
    pub group_id: String,
    pub token_type: u16,
    pub size: usize,
    pub flags: u16,
    pub payload_preview: String,
}

fn is_apcb_tag(tag: &[u8]) -> bool {
    tag.len() == 4
        && tag.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
}

fn parse_apcb_tokn_entries(data: &[u8]) -> Vec<AmdApcbToknEntry> {
    let mut entries = Vec::new();
    let mut pos = 16usize; // skip TOKN block header
    while pos + 8 <= data.len() {
        let gid = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let tok_type = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        let size = u16::from_le_bytes([data[pos + 4], data[pos + 5]]) as usize;
        let flags = u16::from_le_bytes([data[pos + 6], data[pos + 7]]);
        if size < 8 || pos + size > data.len() {
            break;
        }
        let payload = &data[pos + 8..pos + size];
        let preview_len = payload.len().min(24);
        let mut preview = String::new();
        for b in &payload[..preview_len] {
            use std::fmt::Write;
            let _ = write!(&mut preview, "{b:02x}");
        }
        entries.push(AmdApcbToknEntry {
            offset: pos,
            group_id: format!("0x{gid:04x}"),
            token_type: tok_type,
            size,
            flags,
            payload_preview: preview,
        });
        pos += size;
    }
    entries
}

pub fn scan_apcb_blocks(data: &[u8]) -> Vec<AmdApcbBlock> {
    let mut blocks = Vec::new();
    let mut start = 0usize;
    while start + 0x20 <= data.len() {
        let Some(rel) = data[start..].windows(4).position(|w| w == b"APCB") else {
            break;
        };
        let off = start + rel;
        start = off + 4;
        if off + 12 > data.len() {
            break;
        }
        let version = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let header_size = u16::from_le_bytes([data[off + 6], data[off + 7]]) as usize;
        let total_size = u32::from_le_bytes([
            data[off + 8],
            data[off + 9],
            data[off + 10],
            data[off + 11],
        ]) as usize;
        let version_name = match version {
            0x20 if header_size == 0x20 => "v2",
            0x80 if header_size == 0x30 => "v3",
            _ => continue,
        };
        if total_size < 0x20 || total_size > 64 * 1024 * 1024 || off + total_size > data.len() {
            continue;
        }
        // Both v2 and v3 place the first sub-block at +0x20 (the v3
        // `header_size=0x30` includes the first 16-byte ECB2 header).
        let mut pos = 0x20usize;
        while pos + 16 <= total_size {
            let chunk = &data[off..off + total_size];
            let tag_slice = &chunk[pos..pos + 4];
            if tag_slice == b"BCBA" {
                // 4-byte group-boundary marker; the following sub-block starts at pos+4.
                pos += 4;
                continue;
            }
            if !is_apcb_tag(tag_slice) {
                break;
            }
            let group_id = u16::from_le_bytes([chunk[pos + 4], chunk[pos + 5]]);
            let block_header_size = u16::from_le_bytes([chunk[pos + 6], chunk[pos + 7]]) as usize;
            let flags = u32::from_le_bytes([
                chunk[pos + 8],
                chunk[pos + 9],
                chunk[pos + 10],
                chunk[pos + 11],
            ]);
            let block_size = u32::from_le_bytes([
                chunk[pos + 12],
                chunk[pos + 13],
                chunk[pos + 14],
                chunk[pos + 15],
            ]) as usize;
            if block_header_size < 16
                || block_size < block_header_size
                || pos + block_size > total_size
            {
                break;
            }
            let body = &chunk[pos..pos + block_size];
            let tag = String::from_utf8_lossy(tag_slice).to_string();
            let tokn_entries = if tag == "TOKN" {
                parse_apcb_tokn_entries(body)
            } else {
                Vec::new()
            };
            blocks.push(AmdApcbBlock {
                offset: off + pos,
                version: version_name,
                version_raw: format!("0x{version:02x}"),
                total_size,
                header_size: block_header_size,
                tag,
                group_id: format!("0x{group_id:04x}"),
                flags,
                size: block_size,
                tokn_entries,
            });
            pos += block_size;
        }
    }
    blocks
}

pub fn scan_amd_sb800(data: &[u8]) -> AmdGpioReport {
    let scan = scan_firmware(data);
    scan_amd_sb800_with_firmware(data, &scan)
}

pub fn scan_amd_sb800_with_firmware(data: &[u8], scan: &FirmwareScan) -> AmdGpioReport {
    let mut accesses: Vec<AmdMmioAccess> = Vec::new();
    let mut helper_calls: Vec<AmdHelperCall> = Vec::new();
    let mut modules_scanned = 0usize;
    let mut decoded_instructions = 0usize;
    let mut constants: HashSet<u64> = HashSet::new();
    let mut limitations: Vec<String> = Vec::new();

    let mut module_list: Vec<(String, &[u8])> = scan
        .executable_modules
        .iter()
        .map(|m| (m.name.clone(), m.bytes.as_slice()))
        .collect();
    if module_list.is_empty() {
        if parse_te_image(data).is_some() || is_efi_executable(data) {
            module_list.push(("standalone".to_string(), data));
        } else {
            limitations.push(
                "No UEFI PE/TE executable modules found; AMD MMIO scan requires firmware modules."
                    .to_string(),
            );
        }
    }
    // Prefilter modules on executable sections rather than the whole file:
    // ACPI MMIO accesses are instructions in code; data sections may contain
    // D8 FE by coincidence. Modules whose code has no D8 FE and which are not
    // named FCH/CPM/APCB/GPIO are skipped.
    let total_modules = module_list.len();
    let mut skipped_modules = 0usize;
    for (name, bytes) in module_list {
        let name_hit = name.contains("Fch")
            || name.contains("FCH")
            || name.contains("Cpm")
            || name.contains("CPM")
            || name.contains("Apcb")
            || name.contains("APCB")
            || name.contains("Gpio")
            || name.contains("GPIO");
        let has_exec_mmio_bytes = executable_sections_contain_mmio_bytes(bytes);
        if !name_hit && !has_exec_mmio_bytes {
            skipped_modules += 1;
            continue;
        }
        modules_scanned += 1;
        let (a, h, n, c) = decode_module_sections(&name, bytes);
        accesses.extend(a);
        helper_calls.extend(h);
        decoded_instructions += n;
        constants.extend(c);
    }
    if skipped_modules > 0 {
        limitations.push(format!(
            "{skipped_modules} of {total_modules} executable module(s) lacked 0xFED8xx ACPI MMIO immediates and AMD FCH/APCB/CPM/Gpio names and were skipped."
        ));
    }

    let agesa_tables = scan_agesa_tables(data);
    let apcb_blocks = scan_apcb_blocks(data);

    // Stable ordering for deterministic output.
    accesses.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.instruction_ip.cmp(&b.instruction_ip))
            .then_with(|| a.address.cmp(&b.address))
    });
    helper_calls.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.call_ip.cmp(&b.call_ip))
            .then_with(|| a.target.cmp(&b.target))
    });

    let mut blocks: BTreeMap<String, usize> = BTreeMap::new();
    for acc in &accesses {
        *blocks.entry(acc.block_name.to_string()).or_insert(0) += 1;
    }
    let gpio_pins = collect_pin_summaries(&accesses, &helper_calls, "gpio");
    let has_banked = ["gpio0", "gpio_bank1", "gpio_bank2", "gpio_bank3", "remote_gpio"]
        .iter()
        .any(|b| blocks.contains_key(*b));
    let iomux_pins = if has_banked {
        collect_pin_summaries_with(&accesses, &helper_calls, "iomux", |off| Some(off as usize))
    } else {
        collect_pin_summaries(&accesses, &helper_calls, "iomux")
    };
    let banked_gpio_pins: Vec<AmdPinSummary> = [
        ("gpio0", 0usize),
        ("gpio_bank1", 64),
        ("gpio_bank2", 128),
        ("gpio_bank3", 192),
    ]
    .iter()
    .flat_map(|(block, base)| {
        collect_pin_summaries_with(&accesses, &helper_calls, block, |off| {
            Some(base + (off as usize) / 4)
        })
    })
    .collect();
    let mut remote_gpio_pins = collect_pin_summaries_with(
        &accesses,
        &helper_calls,
        "remote_gpio",
        |off| {
            if off < 0xC0 {
                Some(256 + (off as usize) / 4)
            } else {
                Some(256 + (off as usize) - 0xC0)
            }
        },
    );
    remote_gpio_pins.sort_by_key(|p| p.pin);
    let smi_registers = collect_block_offsets(&accesses, &helper_calls, "smi");

    if accesses.is_empty() && helper_calls.is_empty() {
        limitations.push(
            "No direct or helper-mediated accesses to the 0xFED80000 ACPI MMIO window were found in the executable modules."
                .to_string(),
        );
    }
    if gpio_pins.is_empty() && banked_gpio_pins.is_empty() && remote_gpio_pins.is_empty() {
        limitations.push(
            "No GPIO block (0x100), banked GPIO (0x1500..0x1800), or remote GPIO (0x1200) accesses were found; the firmware may configure GPIO through an unhandled indirection or a different MMIO base."
                .to_string(),
        );
    }
    if gpio_pins.is_empty()
        && banked_gpio_pins.is_empty()
        && remote_gpio_pins.is_empty()
        && agesa_tables.iter().all(|t| t.kind != "gpio_control_3byte")
    {
        limitations.push(
            "No GPIO configuration tables (AGESA GPIO_CONTROL 3-byte, or GPIO MMIO writes) were recovered."
                .to_string(),
        );
    }

    let acpi_mmio_constants: Vec<String> = {
        let mut v: Vec<String> = constants
            .iter()
            .filter(|&&v| is_amd_mmio(v) || (v & 0xFFFF_FFFF) == 0xFED8_0000)
            .map(|v| format!("0x{:08x}", v & 0xFFFF_FFFF))
            .collect();
        v.sort();
        v.dedup();
        v
    };

    AmdGpioReport {
        platform: "amd-sb800",
        modules_scanned,
        decoded_instructions,
        acpi_mmio_constants,
        gpio_pins,
        iomux_pins,
        banked_gpio_pins,
        remote_gpio_pins,
        smi_registers,
        mmio_accesses: accesses,
        helper_calls,
        agesa_tables,
        apcb_blocks,
        blocks,
        limitations,
    }
}


// ============================================================================
// Legacy Intel PCH (PchInit/GPIOBASE/PCI config literal evidence, no Ghidra)
// ============================================================================

/// Literal evidence recovered from a legacy Intel PCH firmware image.
///
/// Coreboot's Intel PCH boards (`src/southbridge/intel/common/gpio.c`) program
/// GPIOs through the LPC GPIOBASE (PCI 0:1f.0 config offset 0x48; default
/// 0x0480 on Lynx Point / 0x1400 on some generations) and the legacy GPIO
/// register block (GPIO_USE_SEL 0x00, GP_IO_SEL 0x04, GP_LVL 0x0c, GPO_BLINK
/// 0x18, GPI_INV 0x2c, set2 0x30.., set3 0x40.., reset 0x60..).  Vendor
/// AMI/Insyde/Aptio BIOS images of this era generally do not embed the
/// literal per-board `pch_gpio_map` bitmasks; they configure GPIOs at runtime
/// from policy/HOB/NVRAM through `PchInitPeim`/`PchInitDxe`/`PchSerialGpio`.
/// This scanner therefore reports only executed-instruction literals and module
/// names that are literally present in the image, and never invents pin
/// configurations.
#[derive(Debug, Clone, Serialize)]
pub struct IntelPchPinEntry {
    pub pin: usize,
    /// Raw 16-bit vendor config word (`0x{:04x}`).
    pub config: String,
    /// Legacy sparse-table bit 0: GPIO_USE_SEL (pin is GPIO).
    pub use_sel: Option<bool>,
    /// Legacy sparse-table bit 1: GP_IO_SEL (1 = input, 0 = output).
    pub io_sel: Option<bool>,
    /// Legacy sparse-table bit 2: GP_LVL (1 = high, 0 = low).
    pub level: Option<bool>,
    /// Legacy sparse-table bit 3: GPI_INV (invert input).
    pub invert: Option<bool>,
    /// Legacy sparse-table bit 4: GPO_BLINK.
    pub blink: Option<bool>,
    /// Legacy sparse-table bit 5: GP_RST_SEL (1 = RSMRST, 0 = PWROK).
    pub reset_rsmrst: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelPchGpioMasks {
    /// 32-bit masks for GPIO set 1/2/3 (pins 0..31, 32..63, 64..95).
    pub use_sel: Vec<String>,
    pub io_sel: Vec<String>,
    pub level: Vec<String>,
    /// GPI_INV exists only for set 1 (pins 0..31).
    pub invert: String,
    /// GPO_BLINK exists only for set 1 (pins 0..31).
    pub blink: String,
    pub reset_rsmrst: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelPchPinTable {
    pub module: String,
    /// `sparse_override` (legacy per-pin override list) or `full_96`
    /// (Lynx Point LP-mode full pin table).
    pub table_kind: &'static str,
    pub section: String,
    pub section_offset: usize,
    pub entry_count: usize,
    pub entries: Vec<IntelPchPinEntry>,
    /// Derived 32-bit register masks for sparse override entries. For full_96
    /// tables the bit layout differs (LP conf0/conf1), so this is `None`.
    pub override_masks: Option<IntelPchGpioMasks>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelPchGpioReport {
    pub platform: &'static str,
    pub modules_scanned: usize,
    pub decoded_instructions: usize,
    /// `PchInit*`, `PchSerialGpio*`, `SBDXE`, `SBPEI`, `SaInit*`, etc.
    pub pch_modules: Vec<String>,
    /// Vendor pin configuration tables recovered from PCH/SB modules.
    pub gpio_tables: Vec<IntelPchPinTable>,
    /// Literal PCH/GPIO MMIO bases or addresses (e.g. `0xf80a0000`, `0xf80a00e4`).
    pub mmio_addresses: Vec<String>,
    /// Distinct MMIO page bases derived from addresses in the `0xF80A0000` family
    /// (`0xf80a0000`, `0xf80a0000 + page << 20` patterns collapse to the base).
    pub mmio_bases: Vec<String>,
    /// PCI config index/data ports/addresses (`0xcf8`, `0xcfc`) seen in code.
    pub pci_config_ports: Vec<String>,
    /// Candidate LPC GPIOBASE values or policy field offsets (`0x480`..`0x4f0`,
    /// `0x1400`, ...) seen as instruction immediates in PCH modules. These are
    /// candidates, not verified board pin maps.
    pub candidate_register_offsets: Vec<String>,
    /// I/O port immediates (`in`/`out` instructions) in PCH modules.
    pub io_port_immediates: Vec<String>,
    pub limitations: Vec<String>,
}

fn is_intel_pch_module_name(name: &str) -> bool {
    let nl = name.to_ascii_lowercase();
    nl.starts_with("pchinit")
        || nl.starts_with("pchserialgpio")
        || nl.starts_with("pchgpio")
        || nl.starts_with("pchreset")
        || nl.starts_with("sbpeim")
        || nl.starts_with("sbpei")
        || nl.starts_with("sbdxe")
        || nl.starts_with("sainit")
        || nl.contains("pchinit")
        || nl.contains("pchserialgpio")
        || nl.contains("pchgpio")
}

/// True when `addr` lies in the PCH SB GPIO MMIO window used by Intel
/// Cougar Point / Panther Point / Lynx Point BIOS code (`0xF80A0000` +
/// page/offset bits). Keep this purely literal: do not assume any per-pin
/// semantics.
fn is_intel_pch_mmio(addr: u64) -> bool {
    let a = addr & 0xFFFF_FFFF;
    (0xF80A_0000..=0xF80A_FFFF).contains(&a)
        // B85/Haswell PCH code uses the low 20-bit SB GPIO displacement
        // (`0x000F80A0..0x000F80FF`) and supplies the upper bits from the
        // LPC GPIOBASE BAR (e.g. `and eax, 0xfc000000; add eax, 0xf80a4`).
        || (0x000F_80A0..=0x000F_80FF).contains(&a)
        || (0xFED1_0000..=0xFED1_FFFF).contains(&a)
        || (0xFED0_0000..=0xFED0_FFFF).contains(&a)
}

fn parse_pe_exec_sections_any(bytes: &[u8]) -> Option<(u64, u32, Vec<(u64, usize, usize)>)> {
    if let Some(te) = parse_te_image(bytes) {
        let bitness = if te.machine == 0x8664 { 64 } else { 32 };
        let mut sections = Vec::new();
        for sec in &te.sections {
            let start = sec.raw_offset;
            let len = (sec.raw_size as usize).min(bytes.len().saturating_sub(start));
            if len == 0 {
                continue;
            }
            if sec.characteristics & 0x2000_0000 != 0 || sec.name == ".text" {
                sections.push((te.image_base + sec.virtual_address as u64, start, len));
            }
        }
        return Some((te.image_base, bitness, sections));
    }
    parse_pe_exec_sections(bytes)
}

fn format_u32_hex(v: u32) -> String {
    if v < 0x0001_0000 {
        format!("0x{:04x}", v)
    } else {
        format!("0x{:08x}", v)
    }
}

fn decode_intel_pch_module(
    module_name: &str,
    bytes: &[u8],
    pch_modules: &mut HashSet<String>,
    mmio_addresses: &mut HashSet<u32>,
    mmio_bases: &mut HashSet<u32>,
    pci_ports: &mut HashSet<u16>,
    candidate_offsets: &mut HashSet<u32>,
    io_ports: &mut HashSet<u16>,
    decoded_instructions: &mut usize,
) {
    let Some((_base, bitness, sections)) = parse_pe_exec_sections_any(bytes) else {
        return;
    };
    for (section_va, start, len) in sections {
        let code = &bytes[start..start + len];
        let mut decoder = Decoder::with_ip(bitness, code, section_va, DecoderOptions::NONE);
        while decoder.can_decode() {
            let instr = decoder.decode();
            *decoded_instructions += 1;
            if instr.is_invalid() {
                continue;
            }
            let mnem = instr.mnemonic();
            // Track direct immediates in all operands (MOV/ADD/LEA/PUSH/CMP/...).
            for opi in 0..instr.op_count() {
                let kind = instr.op_kind(opi);
                let is_imm = matches!(
                    kind,
                    OpKind::Immediate8
                        | OpKind::Immediate16
                        | OpKind::Immediate32
                        | OpKind::Immediate64
                        | OpKind::Immediate8to16
                        | OpKind::Immediate8to32
                        | OpKind::Immediate8to64
                        | OpKind::Immediate32to64
                );
                if is_imm {
                    let v = instr.immediate(opi);
                    let v32 = (v & 0xFFFF_FFFF) as u32;
                    if is_intel_pch_mmio(v32 as u64) {
                        mmio_addresses.insert(v32);
                        if (0x000F_80A0..=0x000F_80FF).contains(&v32) {
                            mmio_bases.insert(0xF80A_0000);
                        } else {
                            mmio_bases.insert(v32 & 0xFFFF_0000);
                        }
                    }
                    if (v32 == 0xCF8 || v32 == 0xCFC) && v <= u16::MAX as u64 {
                        pci_ports.insert(v32 as u16);
                    }
                    // Only offsets defined by coreboot's Intel PCH GPIO code
                    // (`src/southbridge/intel/common/gpio.c` register block and
                    // LPC GPIOBASE default values) are reported as candidates.
                    if matches!(
                        v32,
                        0x480 | 0x1400 | 0x48 | 0x00 | 0x04 | 0x0c | 0x18 | 0x2c
                            | 0x30 | 0x34 | 0x38 | 0x40 | 0x44 | 0x60 | 0x64 | 0x68
                    ) {
                        candidate_offsets.insert(v32);
                    }
                }
            }
            // Direct memory operands whose absolute displacement lies in PCH MMIO.
            for opi in 0..instr.op_count() {
                if instr.op_kind(opi) == OpKind::Memory {
                    let disp = instr.memory_displacement64() as u32;
                    if is_intel_pch_mmio(disp as u64) {
                        mmio_addresses.insert(disp);
                        if (0x000F_80A0..=0x000F_80FF).contains(&disp) {
                            mmio_bases.insert(0xF80A_0000);
                        } else {
                            mmio_bases.insert(disp & 0xFFFF_0000);
                        }
                    }
                }
            }
            // I/O port operations (IN/OUT) with immediate port numbers.
            if matches!(mnem, iced_x86::Mnemonic::In | iced_x86::Mnemonic::Out) {
                for opi in 0..instr.op_count() {
                    if instr.op_kind(opi) == OpKind::Immediate8 {
                        io_ports.insert((instr.immediate(opi) & 0xFF) as u16);
                    }
                }
            }
            if instr.is_ip_rel_memory_operand() {
                // RIP-relative loads from embedded data tables are not followed;
                // they are recorded only through module names and direct literals.
            }
        }
    }
    if is_intel_pch_module_name(module_name) {
        pch_modules.insert(module_name.to_string());
    }
}

#[derive(Debug, Clone)]
struct IntelPchSectionInfo {
    name: String,
    start: usize,
    len: usize,
    exec: bool,
}

/// Parse all PE sections (code and data) of a PE32/PE32+ image.
fn parse_pe_sections_all(bytes: &[u8]) -> Option<(u64, u32, Vec<IntelPchSectionInfo>)> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    let opt_off = pe_off + 24;
    if opt_off + opt_size > bytes.len() || opt_size < 2 {
        return None;
    }
    let magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
    let (bitness, image_base) = match magic {
        0x20B if opt_size >= 32 => (
            64u32,
            u64::from_le_bytes([
                bytes[opt_off + 24],
                bytes[opt_off + 25],
                bytes[opt_off + 26],
                bytes[opt_off + 27],
                bytes[opt_off + 28],
                bytes[opt_off + 29],
                bytes[opt_off + 30],
                bytes[opt_off + 31],
            ]),
        ),
        0x10B if opt_size >= 32 => (
            32u32,
            u32::from_le_bytes([
                bytes[opt_off + 28],
                bytes[opt_off + 29],
                bytes[opt_off + 30],
                bytes[opt_off + 31],
            ]) as u64,
        ),
        _ => return None,
    };
    let sec_table = opt_off + opt_size;
    let mut sections = Vec::new();
    for i in 0..num_sections {
        let o = sec_table + i * 40;
        if o + 40 > bytes.len() {
            break;
        }
        let raw_name = &bytes[o..o + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).to_string();
        let raw_size =
            u32::from_le_bytes([bytes[o + 16], bytes[o + 17], bytes[o + 18], bytes[o + 19]])
                as usize;
        let raw_ptr =
            u32::from_le_bytes([bytes[o + 20], bytes[o + 21], bytes[o + 22], bytes[o + 23]])
                as usize;
        let chars = u32::from_le_bytes([bytes[o + 36], bytes[o + 37], bytes[o + 38], bytes[o + 39]]);
        if raw_size == 0 || raw_ptr >= bytes.len() {
            continue;
        }
        let len = raw_size.min(bytes.len().saturating_sub(raw_ptr));
        if len == 0 {
            continue;
        }
        let exec = chars & 0x2000_0000 != 0 || name == ".text";
        sections.push(IntelPchSectionInfo {
            name,
            start: raw_ptr,
            len,
            exec,
        });
    }
    Some((image_base, bitness, sections))
}

/// Parse all TE sections (code and data) of a Terse Executable image.
fn parse_te_sections_all(bytes: &[u8]) -> Option<Vec<IntelPchSectionInfo>> {
    let te = parse_te_image(bytes)?;
    let mut sections = Vec::new();
    for sec in &te.sections {
        let start = sec.raw_offset;
        let len = (sec.raw_size as usize).min(bytes.len().saturating_sub(start));
        if len == 0 {
            continue;
        }
        let exec = sec.characteristics & 0x2000_0000 != 0 || sec.name == ".text";
        sections.push(IntelPchSectionInfo {
            name: sec.name.clone(),
            start,
            len,
            exec,
        });
    }
    Some(sections)
}

fn parse_intel_pch_sections_all(bytes: &[u8]) -> Option<Vec<IntelPchSectionInfo>> {
    if let Some(te) = parse_te_sections_all(bytes) {
        return Some(te);
    }
    parse_pe_sections_all(bytes).map(|(_, _, sections)| sections)
}

fn decode_sparse_pin_entry(pin: usize, cfg: u16) -> IntelPchPinEntry {
    IntelPchPinEntry {
        pin,
        config: format!("0x{cfg:04x}"),
        use_sel: Some(cfg & 0x0001 != 0),
        io_sel: Some(cfg & 0x0002 != 0),
        level: Some(cfg & 0x0004 != 0),
        invert: Some(cfg & 0x0008 != 0),
        blink: Some(cfg & 0x0010 != 0),
        reset_rsmrst: Some(cfg & 0x0020 != 0),
    }
}

fn derive_sparse_override_masks(entries: &[(usize, u16)]) -> IntelPchGpioMasks {
    let mut use_sel = [0u32; 3];
    let mut io_sel = [0u32; 3];
    let mut level = [0u32; 3];
    let mut reset_rsmrst = [0u32; 3];
    let mut invert = 0u32;
    let mut blink = 0u32;
    for &(pin, cfg) in entries {
        if pin >= 96 {
            continue;
        }
        let set = pin / 32;
        let bit = 1u32 << (pin % 32);
        if cfg & 0x0001 != 0 {
            use_sel[set] |= bit;
        }
        if cfg & 0x0002 != 0 {
            io_sel[set] |= bit;
        }
        if cfg & 0x0004 != 0 {
            level[set] |= bit;
        }
        if cfg & 0x0008 != 0 && set == 0 {
            invert |= bit;
        }
        if cfg & 0x0010 != 0 && set == 0 {
            blink |= bit;
        }
        if cfg & 0x0020 != 0 {
            reset_rsmrst[set] |= bit;
        }
    }
    IntelPchGpioMasks {
        use_sel: use_sel.iter().map(|v| format!("0x{v:08x}")).collect(),
        io_sel: io_sel.iter().map(|v| format!("0x{v:08x}")).collect(),
        level: level.iter().map(|v| format!("0x{v:08x}")).collect(),
        invert: format!("0x{invert:08x}"),
        blink: format!("0x{blink:08x}"),
        reset_rsmrst: reset_rsmrst.iter().map(|v| format!("0x{v:08x}")).collect(),
    }
}

/// Parse an SBPEI-style sparse override list at `start`: entries are
/// `(u16 pin, u16 cfg)` with strictly increasing `pin < 96`, terminated by
/// `pin == 0xffff` (cfg `0xffff` or `0`). Returns `(entries, end_offset)`.
fn parse_sparse_override_at(data: &[u8], start: usize) -> Option<(Vec<(usize, u16)>, usize)> {
    let mut entries = Vec::new();
    let mut pos = start;
    let mut last_pin: Option<usize> = None;
    while pos + 4 <= data.len() {
        let pin = u16::from_le_bytes([data[pos], data[pos + 1]]);
        let cfg = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        if pin == 0xFFFF {
            if cfg == 0xFFFF {
                return Some((entries, pos + 4));
            }
            return None;
        }
        let p = pin as usize;
        if p >= 96 {
            return None;
        }
        if let Some(lp) = last_pin {
            if p <= lp {
                return None;
            }
        }
        if cfg & !0x03FF != 0 {
            return None;
        }
        entries.push((p, cfg));
        last_pin = Some(p);
        pos += 4;
    }
    None
}

fn scan_sparse_override_tables(data: &[u8]) -> Vec<(usize, Vec<(usize, u16)>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let pin = u16::from_le_bytes([data[off], data[off + 1]]);
        let cfg = u16::from_le_bytes([data[off + 2], data[off + 3]]);
        if pin as usize >= 96 || cfg > 0x03FF {
            off += 2;
            continue;
        }
        if let Some((entries, end)) = parse_sparse_override_at(data, off) {
            if entries.len() >= 8 {
                out.push((off, entries));
                off = end;
                continue;
            }
        }
        off += 2;
    }
    out
}

/// Find a Lynx Point LP-mode full 96-entry `(u16 pin, u16 cfg)` table where
/// pins run 0..=95 in order and cfg words stay in the LP bit layout range.
fn scan_full_96_tables(data: &[u8]) -> Vec<(usize, Vec<u16>)> {
    let mut out = Vec::new();
    if data.len() < 384 {
        return out;
    }
    let mut off = 0usize;
    while off + 384 <= data.len() {
        let p0 = u16::from_le_bytes([data[off], data[off + 1]]);
        let c0 = u16::from_le_bytes([data[off + 2], data[off + 3]]);
        if p0 != 0 || c0 > 0x07FF {
            off += 2;
            continue;
        }
        let mut cfgs = Vec::with_capacity(96);
        let mut valid = true;
        let mut nonzero = 0usize;
        for i in 0..96usize {
            let o = off + i * 4;
            let p = u16::from_le_bytes([data[o], data[o + 1]]);
            let c = u16::from_le_bytes([data[o + 2], data[o + 3]]);
            if p as usize != i || c > 0x07FF {
                valid = false;
                break;
            }
            if c != 0 {
                nonzero += 1;
            }
            cfgs.push(c);
        }
        if valid && nonzero >= 16 {
            let mut distinct = cfgs.clone();
            distinct.sort_unstable();
            distinct.dedup();
            if distinct.len() >= 2 {
                out.push((off, cfgs));
                off += 384;
                continue;
            }
        }
        off += 2;
    }
    out
}

fn scan_intel_pch_stock_tables(module_name: &str, bytes: &[u8]) -> Vec<IntelPchPinTable> {
    let Some(sections) = parse_intel_pch_sections_all(bytes) else {
        return Vec::new();
    };
    let mut tables = Vec::new();
    for sec in &sections {
        if sec.exec || sec.name == ".reloc" {
            continue;
        }
        let data = &bytes[sec.start..sec.start + sec.len];
        let full_tables = scan_full_96_tables(data);
        let full_ranges: Vec<(usize, usize)> = full_tables
            .iter()
            .map(|(off, _)| (*off, off + 96 * 4))
            .collect();
        for (off, cfgs) in full_tables {
            let entries = cfgs
                .iter()
                .enumerate()
                .map(|(pin, &cfg)| IntelPchPinEntry {
                    pin,
                    config: format!("0x{cfg:04x}"),
                    use_sel: None,
                    io_sel: None,
                    level: None,
                    invert: None,
                    blink: None,
                    reset_rsmrst: None,
                })
                .collect();
            tables.push(IntelPchPinTable {
                module: module_name.to_string(),
                table_kind: "full_96",
                section: sec.name.clone(),
                section_offset: off,
                entry_count: 96,
                entries,
                override_masks: None,
                notes: vec![
                    "Lynx Point LP-mode full 96-entry (pin 0..95, cfg) table literally present in stock module data."
                        .to_string(),
                    "Vendor SBPEI applies this table when the LPC 0:1f.0 device ID is an LP mobile ID (0x9c41..0x9c47); each cfg word targets per-pin GPIO_CONFIG0/1 at GPIOBASE+0x1d00+pin*8 instead of the legacy 32-bit register block."
                        .to_string(),
                    "LP decode observed in vendor SBPEI consumer: bit0->conf0[0] (GPIO mode), bit1->conf0[2] (input), bit2->conf0[31] (level high), bit3->conf0[3] (invert), bit7->conf0[4] (IRQ level), bit8->conf1[2] (sense disable), bit9/bit10->conf1[0]/conf1[1] (pull); bits 4-6 and 11-15 are not mapped by that branch."
                        .to_string(),
                ],
            });
        }
        for (off, pairs) in scan_sparse_override_tables(data) {
            // A suffix of a full_96 table can look like a sparse override list
            // (increasing pins <= 95, small cfg words) if a later byte pattern
            // happens to look like 0xffffffff. Never report overlapping tables.
            let sparse_end = off + pairs.len() * 4;
            if full_ranges
                .iter()
                .any(|&(fstart, fend)| off < fend && fstart < sparse_end)
            {
                continue;
            }
            let entries = pairs
                .iter()
                .map(|&(pin, cfg)| decode_sparse_pin_entry(pin, cfg))
                .collect();
            let override_masks = Some(derive_sparse_override_masks(&pairs));
            tables.push(IntelPchPinTable {
                module: module_name.to_string(),
                table_kind: "sparse_override",
                section: sec.name.clone(),
                section_offset: off,
                entry_count: pairs.len(),
                entries,
                override_masks,
                notes: vec![
                    "Vendor sparse (u16 pin, u16 cfg) override list terminated by 0xffffffff, literally present in stock module data."
                        .to_string(),
                    "Applied by vendor SBPEI as read-modify-write overrides over the legacy LPC GPIOBASE register block (GPIOBASE set to 0x1c00 through LPC 0:1f.0 config 0x48); unlisted pins are untouched and keep prior/hardware state, so the derived masks are not a complete 96-pin board map."
                        .to_string(),
                    "Legacy cfg bits: bit0 GPIO_USE_SEL, bit1 GP_IO_SEL (1=input), bit2 GP_LVL (1=high), bit3 GPI_INV (set1 only), bit4 GPO_BLINK (set1 only), bit5 GP_RST_SEL (1=RSMRST, 0=PWROK)."
                        .to_string(),
                ],
            });
        }
    }
    tables
}

pub fn scan_intel_pch(data: &[u8]) -> IntelPchGpioReport {
    let scan = scan_firmware(data);
    scan_intel_pch_with_firmware(data, &scan)
}

pub fn scan_intel_pch_with_firmware(data: &[u8], scan: &FirmwareScan) -> IntelPchGpioReport {
    let mut pch_modules = HashSet::new();
    let mut mmio_addresses = HashSet::new();
    let mut mmio_bases = HashSet::new();
    let mut pci_ports = HashSet::new();
    let mut candidate_offsets = HashSet::new();
    let mut io_ports = HashSet::new();
    let mut decoded_instructions = 0usize;
    let mut modules_scanned = 0usize;
    let mut gpio_tables: Vec<IntelPchPinTable> = Vec::new();

    let mut module_list: Vec<(String, &[u8])> = scan
        .executable_modules
        .iter()
        .map(|m| (m.name.clone(), m.bytes.as_slice()))
        .collect();
    if module_list.is_empty()
        && (parse_te_image(data).is_some()
            || is_efi_executable(data)
            || parse_pe_sections_all(data).is_some())
    {
        module_list.push(("standalone".to_string(), data));
    }

    let total_modules = module_list.len();
    let mut skipped = 0usize;
    for (name, bytes) in module_list {
        // Always inspect PE/TE data sections for literal vendor stock pin tables,
        // even for modules without code-level PCH hints (e.g. standalone SBPEI).
        gpio_tables.extend(scan_intel_pch_stock_tables(&name, bytes));
        let name_hit = is_intel_pch_module_name(&name);
        // Quick executable-section prefilter: PCH MMIO `0xF80A` or PCI config
        // `0xCF8`/`0xCFC` literal bytes, or a PCH module name.
        let has_hint = {
            let mut hit = name_hit;
            if !hit {
                if let Some((_, _, sections)) = parse_pe_exec_sections_any(bytes) {
                    for (_, start, len) in sections {
                        let code = &bytes[start..start + len];
                        if code.windows(2).any(|w| w == [0x0A, 0xF8])
                            || code.windows(2).any(|w| w == [0xF8, 0x0C])
                            || code.windows(2).any(|w| w == [0xFC, 0x0C])
                        {
                            hit = true;
                            break;
                        }
                    }
                }
            }
            hit
        };
        if !has_hint {
            skipped += 1;
            continue;
        }
        modules_scanned += 1;
        decode_intel_pch_module(
            &name,
            bytes,
            &mut pch_modules,
            &mut mmio_addresses,
            &mut mmio_bases,
            &mut pci_ports,
            &mut candidate_offsets,
            &mut io_ports,
            &mut decoded_instructions,
        );
    }

    // Deterministic ordering: module, section, offset, kind.
    gpio_tables.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.section.cmp(&b.section))
            .then_with(|| a.section_offset.cmp(&b.section_offset))
            .then_with(|| a.table_kind.cmp(b.table_kind))
    });

    // Deduplicate identical stock tables copied into multiple firmware
    // volumes (e.g. ASUS images contain two identical SBPEI copies at the
    // same section offset). Keep the first occurrence.
    let mut deduped_tables: Vec<IntelPchPinTable> = Vec::new();
    let mut seen_tables: HashSet<(String, String, String, Vec<(usize, String)>)> = HashSet::new();
    for t in gpio_tables {
        let key = (
            t.module.clone(),
            t.table_kind.to_string(),
            t.section.clone(),
            t.entries
                .iter()
                .map(|e| (e.pin, e.config.clone()))
                .collect::<Vec<_>>(),
        );
        if seen_tables.insert(key) {
            deduped_tables.push(t);
        }
    }
    let gpio_tables = deduped_tables;

    let mut limitations = Vec::new();
    if total_modules == 0 {
        limitations.push(
            "No UEFI PE/TE executable modules found; legacy Intel PCH scan requires firmware modules."
                .to_string(),
        );
    } else if skipped > 0 {
        limitations.push(format!(
            "{skipped} of {total_modules} executable module(s) lacked PCH/PCI-config code hints and PCH module names for disassembly; their PE/TE data sections were still scanned for stock pin tables."
        ));
    }
    if mmio_addresses.is_empty() && pch_modules.is_empty() {
        limitations.push(
            "No 0xF80Axxxx PCH GPIO MMIO literals or PchInit/PchSerialGpio/SB modules were found in the executable code."
                .to_string(),
        );
    }
    limitations.push(
        "Vendor legacy Intel BIOS images do not embed Coreboot's literal `pch_gpio_map` bitmasks; the scanner recovers vendor stock pin tables literally present in PE/TE data sections (SBPEI-style sparse override lists and LP-mode full 96-entry tables) plus code/module literals. Sparse override tables are read-modify-write deltas over legacy GPIOBASE registers and do not describe a complete 96-pin board map; a dynamic SBPEI PPI-provided table is not statically recoverable."
            .to_string(),
    );
    if gpio_tables.is_empty() {
        limitations.push(
            "No vendor stock Intel PCH pin table (SBPEI-style sparse override list or LP-mode full 96-entry table) was found in the PE/TE data sections."
                .to_string(),
        );
    }

    let mut pch_modules_v: Vec<String> = pch_modules.into_iter().collect();
    pch_modules_v.sort();
    let mut mmio_addresses_v: Vec<String> =
        mmio_addresses.into_iter().map(format_u32_hex).collect();
    mmio_addresses_v.sort();
    let mut mmio_bases_v: Vec<String> = mmio_bases.into_iter().map(format_u32_hex).collect();
    mmio_bases_v.sort();
    let mut pci_ports_v: Vec<String> = pci_ports
        .into_iter()
        .map(|p| format!("0x{:03x}", p))
        .collect();
    pci_ports_v.sort();
    let mut candidate_offsets_v: Vec<String> = candidate_offsets
        .into_iter()
        .map(|v| format!("0x{:x}", v))
        .collect();
    candidate_offsets_v.sort();
    let mut io_ports_v: Vec<String> = io_ports
        .into_iter()
        .map(|p| format!("0x{:x}", p))
        .collect();
    io_ports_v.sort();

    let _ = data;
    IntelPchGpioReport {
        platform: "intel-pch",
        modules_scanned,
        decoded_instructions,
        pch_modules: pch_modules_v,
        gpio_tables,
        mmio_addresses: mmio_addresses_v,
        mmio_bases: mmio_bases_v,
        pci_config_ports: pci_ports_v,
        candidate_register_offsets: candidate_offsets_v,
        io_port_immediates: io_ports_v,
        limitations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alderlake_pad_decodes_documented_fields_and_rejects_invalid() {
        // GPO high: direction bits [9:8] = 2 (output), level bit0 = 1,
        // pad mode [13:10] = 0 (GPIO), reset [31:30] = 2 (PLTRST).
        let dw0 = (1 << 0) | (2 << 8) | (0 << 10) | (2 << 30);
        let dw1 = 0x0400; // termination [13:10] = 1? reserved; use 0x0a << 10 for UP_5K
        assert!(!AlderLakeGpioPadConfig { dw0, dw1, dw2: 0, dw3: 0 }.validate());
        let dw1 = 0x0a << 10;
        let cfg = AlderLakeGpioPadConfig { dw0, dw1, dw2: 0, dw3: 0 };
        assert!(cfg.validate());
        assert_eq!(cfg.pad_mode(), PadMode::Gpio);
        assert_eq!(cfg.direction(), PadDirection::Output);
        assert_eq!(cfg.output_value(), 1);
        assert_eq!(cfg.reset_config(), PadReset::Pltrst);
        assert_eq!(cfg.termination(), PadPull::Up5k);
        assert!(!cfg.has_interrupt());

        // Reserved bits [15:14] set must be rejected.
        let bad = AlderLakeGpioPadConfig { dw0: dw0 | (1 << 14), dw1, dw2: 0, dw3: 0 };
        assert!(!bad.validate());
        // All-ones words are sentinel/empty entries.
        assert!(!AlderLakeGpioPadConfig { dw0: 0xffff_ffff, dw1: 0xffff_ffff, dw2: 0, dw3: 0 }.validate());
        // Reserved termination encoding 1 is invalid.
        assert!(!AlderLakeGpioPadConfig { dw0, dw1: 1 << 10, dw2: 0, dw3: 0 }.validate());
        // Too short input cannot parse.
        assert!(AlderLakeGpioPadConfig::from_bytes(&[0u8; 4]).is_none());
    }

    #[test]
    fn alderlake_helpers_resolve_group_names() {
        assert_eq!(get_pad_name("GPP_A", 3), "GPP_A3");
        assert_eq!(get_pad_name("VGPIO_PCIE", 2), "VGPIO_PCIE_2");
        assert_eq!(get_pad_name("VGPIO", 4), "VGPIO_4");
        assert_eq!(resolve_global_pad_name(0), Some(("GPP_I".to_string(), 0)));
        assert_eq!(resolve_global_pad_name(23), Some(("GPP_R".to_string(), 0)));
        assert_eq!(resolve_global_pad_name(400), None);
    }

    #[test]
    fn sparse_override_decoding_and_mask_derivation() {
        let entries = vec![(0usize, 0x000bu16), (2, 0x0000), (45, 0x0023)];
        let first = decode_sparse_pin_entry(0, 0x000b);
        assert_eq!(first.use_sel, Some(true));
        assert_eq!(first.io_sel, Some(true));
        assert_eq!(first.level, Some(false));
        assert_eq!(first.invert, Some(true));
        assert_eq!(first.reset_rsmrst, Some(false));
        let masks = derive_sparse_override_masks(&entries);
        assert_eq!(masks.use_sel.len(), 3);
        // pin 45 lives in set 1 (bit 13), reset bit set for pin 45 (0x0020).
        assert_eq!(masks.use_sel[1], format!("0x{:08x}", 1u32 << 13));
        assert_eq!(masks.reset_rsmrst[1], format!("0x{:08x}", 1u32 << 13));
        // pin 0 invert goes into the global 32-bit invert mask.
        assert_eq!(masks.invert, "0x00000001");
    }
}
