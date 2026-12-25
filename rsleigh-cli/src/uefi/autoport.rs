//! Generic vendor stock UEFI/BIOS -> coreboot autoport reconstruction,
//! deterministic GPIO register simulator, coreboot `gpio.c` parser, and
//! stock-vs-coreboot audit engine.
//!
//! No board-name tables: stock tables come from the existing vendor scanners
//! (`uefi::gpio`, `uefi::fsp_gpio`), while the coreboot side parses arbitrary
//! `gpio.c` sources (legacy Intel PCH bitmask structs, Lynx Point LP
//! `pch_lp_gpio_map`, Intel `PAD_CFG_*` macros/raw structs, and AMD
//! `soc_amd_gpio` macros). Sparse vendor override tables are RMW deltas:
//! unlisted pins stay `Unknown`, never fabricated.

use super::fsp_gpio::{
    fsp_profile_names, is_fsp_profile, scan_fsp_gpio_with_profile_and_firmware, FspGpioPad,
    FspGpioReport,
};
use super::gpio::{
    scan_alderlake_with_firmware, scan_amd_sb800_with_firmware, scan_intel_pch_with_firmware,
    AlderLakePad, AmdGpioReport, IntelPchGpioReport, IntelPchPinEntry, IntelPchPinTable,
};
use super::{scan_firmware, FirmwareScan};
use crate::firmware_params::scan_firmware_params;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_AUTOPORT_PINS: usize = 4096;
pub const MAX_AUTOPORT_FINDINGS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoportPlatform {
    IntelPch,
    IntelFsp,
    Alderlake,
    AmdSb800,
    Unknown,
}

impl AutoportPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoportPlatform::IntelPch => "intel-pch",
            AutoportPlatform::IntelFsp => "intel-fsp",
            AutoportPlatform::Alderlake => "alderlake",
            AutoportPlatform::AmdSb800 => "amd-sb800",
            AutoportPlatform::Unknown => "unknown",
        }
    }
}

/// Tri-state field: `Unknown` means the vendor stock bytes did not state a
/// value (for example a pin omitted from a sparse RMW override list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "value")]
pub enum FieldState<T> {
    Known(T),
    Unknown,
}

impl<T> FieldState<T> {
    pub fn is_known(&self) -> bool {
        matches!(self, FieldState::Known(_))
    }
}

fn known<T>(v: T) -> FieldState<T> {
    FieldState::Known(v)
}

fn as_str_field<'a, T: AsRef<str>>(f: &'a FieldState<T>) -> Option<&'a str> {
    match f {
        FieldState::Known(v) => Some(v.as_ref()),
        FieldState::Unknown => None,
    }
}

/// Normalized logical pin record shared across platforms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NormalizedPin {
    /// `GPIO_<n>` for legacy PCH/AMD numeric pins, or pad name (`GPP_A0`, ...).
    pub id: String,
    pub pin: Option<usize>,
    pub mode: FieldState<String>,
    pub direction: FieldState<String>,
    pub level: FieldState<String>,
    pub invert: FieldState<bool>,
    pub blink: FieldState<bool>,
    pub reset: FieldState<String>,
    pub interrupt: FieldState<String>,
    pub trigger: FieldState<String>,
    pub pull: FieldState<String>,
    pub sense: FieldState<String>,
    pub raw: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorebootLegacyPin {
    pub pin: usize,
    pub mode: Option<String>,
    pub direction: Option<String>,
    pub level: Option<String>,
    pub invert: Option<bool>,
    pub blink: Option<bool>,
    pub reset: Option<String>,
}

/// Lynx Point LP `pch_lp_gpio_map` entry decoded from coreboot `gpio.c`.
#[derive(Debug, Clone, Serialize)]
pub struct CorebootLpPin {
    pub pin: usize,
    pub conf0: Option<u32>,
    pub conf1: Option<u32>,
    pub owner: Option<String>,
    pub route: Option<String>,
    pub irqen: Option<bool>,
    pub reset: Option<String>,
    pub blink: Option<bool>,
    pub pirq: Option<bool>,
    pub mode: Option<String>,
    pub direction: Option<String>,
    pub level: Option<String>,
    pub invert: Option<bool>,
    pub trigger: Option<String>,
    pub pull: Option<String>,
    pub sense: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorebootMacroPin {
    pub pad: String,
    pub macro_name: String,
    pub args: Vec<String>,
    pub raw: String,
    pub mode: Option<String>,
    pub direction: Option<String>,
    pub level: Option<String>,
    pub reset: Option<String>,
    pub pull: Option<String>,
    pub wake: Option<String>,
    pub trigger: Option<String>,
    pub interrupt: Option<String>,
    pub invert: Option<bool>,
    pub raw_struct: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorebootGpioAuditReport {
    pub schema: &'static str,
    pub status: &'static str,
    pub source_file: String,
    pub format: &'static str,
    pub legacy_pins: Vec<CorebootLegacyPin>,
    pub lp_pins: Vec<CorebootLpPin>,
    pub macro_pins: Vec<CorebootMacroPin>,
    pub limitations: Vec<String>,
}

/// Parse a coreboot `gpio.c` / `gpio.h` source generically.
pub fn parse_coreboot_gpio_source(source_file: &str, text: &str) -> CorebootGpioAuditReport {
    let mut legacy_pins = Vec::new();
    let mut lp_pins = Vec::new();
    let mut macro_pins = Vec::new();
    let mut limitations = Vec::new();
    let mut format = "unknown";

    let has_legacy = text.contains("struct pch_gpio_map")
        || text.contains("pch_gpio_set1")
        || text.contains("GPIO_MODE_GPIO")
        || text.contains("GPIO_DIR_INPUT");
    let has_lp = text.contains("pch_lp_gpio_map") || text.contains("LP_GPIO_");
    let has_macros = text.contains("PAD_CFG_")
        || text.contains("PAD_G")
        || text.contains("soc_amd_gpio")
        || text.contains("PAD_NF")
        || text.contains("PAD_NC");

    if has_legacy && !has_lp {
        format = if has_macros { "mixed" } else { "pch-legacy" };
        legacy_pins = parse_legacy_pch_masks(text);
    } else if has_lp {
        format = if has_macros { "mixed" } else { "pch-lp" };
        lp_pins = parse_lynxpoint_lp_map(text);
        if lp_pins.is_empty() && has_legacy {
            legacy_pins = parse_legacy_pch_masks(text);
        }
    }
    if has_macros {
        let is_amd = text.contains("soc_amd_gpio")
            || text.contains("amdblocks")
            || text.contains("PAD_GPO(GPIO_")
            || text.contains("PAD_NF(GPIO_");
        if format == "unknown" {
            format = if is_amd { "amd-pad-cfg" } else { "intel-pad-cfg" };
        }
        macro_pins = parse_pad_cfg_macros(text, is_amd);
    }

    if legacy_pins.is_empty() && lp_pins.is_empty() && macro_pins.is_empty() {
        limitations.push(
            "No coreboot pin configurations recognized (expected struct pch_gpio_map bitfields, pch_lp_gpio_map/LP_GPIO_*, PAD_CFG_* macros, or soc_amd_gpio PAD_* macros)."
                .to_string(),
        );
    }

    let status = if legacy_pins.is_empty() && lp_pins.is_empty() && macro_pins.is_empty() {
        "partial"
    } else {
        "ok"
    };

    CorebootGpioAuditReport {
        schema: "rsleigh.coreboot-gpio-audit/v1",
        status,
        source_file: source_file.to_string(),
        format,
        legacy_pins,
        lp_pins,
        macro_pins,
        limitations,
    }
}

fn strip_c_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyMaskKind {
    Mode,
    Direction,
    Level,
    Reset,
    Invert,
    Blink,
}

/// Parse legacy `struct pch_gpio_set{1,2,3}` initializers. Omitted bitfields
/// are implicit zero: mode=NATIVE, dir=OUT, level=LOW, reset=PWROK,
/// invert=false, blink=false.
fn parse_legacy_pch_masks(text: &str) -> Vec<CorebootLegacyPin> {
    let clean = strip_c_comments(text);
    let mut map: BTreeMap<usize, CorebootLegacyPin> = BTreeMap::new();
    for set in 1..=3usize {
        let marker = format!("struct pch_gpio_set{set}");
        let mut search = 0usize;
        while let Some(rel) = clean[search..].find(&marker) {
            let start = search + rel;
            let Some(eq_rel) = clean[start..].find('=') else {
                break;
            };
            let eq = start + eq_rel;
            let Some(brace_rel) = clean[eq..].find('{') else {
                break;
            };
            let brace = eq + brace_rel;
            let Some(end_rel) = clean[brace..].find("};") else {
                break;
            };
            let end = brace + end_rel;
            let before = &clean[start..eq];
            let var_name = before
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_start_matches('*')
                .trim();
            let lower_name = var_name.to_ascii_lowercase();
            let kind = if lower_name.contains("mode") {
                LegacyMaskKind::Mode
            } else if lower_name.contains("direction") {
                LegacyMaskKind::Direction
            } else if lower_name.contains("level") {
                LegacyMaskKind::Level
            } else if lower_name.contains("reset") {
                LegacyMaskKind::Reset
            } else if lower_name.contains("invert") {
                LegacyMaskKind::Invert
            } else if lower_name.contains("blink") {
                LegacyMaskKind::Blink
            } else {
                search = end + 2;
                continue;
            };

            let body = &clean[brace + 1..end];
            for line in body.split(',') {
                let line = line.trim();
                let Some(dot) = line.find(".gpio") else {
                    continue;
                };
                let rest = &line[dot + 5..];
                let Some(eq_rel) = rest.find('=') else {
                    continue;
                };
                let pin_str = rest[..eq_rel].trim();
                let Ok(pin) = pin_str.parse::<usize>() else {
                    continue;
                };
                let val = rest[eq_rel + 1..].trim();
                let entry = map.entry(pin).or_insert_with(|| CorebootLegacyPin {
                    pin,
                    mode: None,
                    direction: None,
                    level: None,
                    invert: None,
                    blink: None,
                    reset: None,
                });
                match kind {
                    LegacyMaskKind::Mode => {
                        entry.mode = Some(
                            if val.contains("GPIO_MODE_GPIO") || val.contains("GPIO_MODE_NONE") {
                                "GPIO"
                            } else {
                                "NATIVE"
                            }
                            .to_string(),
                        );
                    }
                    LegacyMaskKind::Direction => {
                        entry.direction = Some(
                            if val.contains("INPUT") { "IN" } else { "OUT" }.to_string(),
                        );
                    }
                    LegacyMaskKind::Level => {
                        entry.level =
                            Some(if val.contains("HIGH") { "HIGH" } else { "LOW" }.to_string());
                    }
                    LegacyMaskKind::Reset => {
                        entry.reset = Some(
                            if val.contains("RSMRST") { "RSMRST" } else { "PWROK" }.to_string(),
                        );
                    }
                    LegacyMaskKind::Invert => {
                        entry.invert = Some(val.contains("INVERT") && !val.contains("NO_INVERT"));
                    }
                    LegacyMaskKind::Blink => {
                        entry.blink = Some(val.contains("BLINK") && !val.contains("NO_BLINK"));
                    }
                }
            }
            search = end + 2;
        }
    }
    map.into_values().collect()
}

/// Evaluate simple C constant expressions (numbers, bitwise ops, shifts, and
/// the coreboot Intel/AMD GPIO constants). Returns `None` when unknown tokens
/// remain.
fn eval_c_expr(expr: &str) -> Option<u32> {
    #[derive(Clone, Debug)]
    enum Tok {
        Num(u32),
        Ident(String),
        LParen,
        RParen,
        Comma,
        Or,
        And,
        Shl,
        Shr,
        Plus,
        Minus,
        Not,
    }
    let bytes = expr.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            if c == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                let s = std::str::from_utf8(&bytes[start + 2..i]).ok()?;
                let v = u32::from_str_radix(&s.replace('_', ""), 16).ok()?;
                toks.push(Tok::Num(v));
            } else {
                while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                let s = std::str::from_utf8(&bytes[start..i]).ok()?;
                let s = s.trim_end_matches(|ch: char| ch.is_ascii_alphabetic());
                let v = s.replace('_', "").parse::<u32>().ok()?;
                toks.push(Tok::Num(v));
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok::Ident(std::str::from_utf8(&bytes[start..i]).ok()?.to_string()));
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'<' && bytes[i + 1] == b'<' {
            toks.push(Tok::Shl);
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'>' && bytes[i + 1] == b'>' {
            toks.push(Tok::Shr);
            i += 2;
            continue;
        }
        match c {
            b'(' => toks.push(Tok::LParen),
            b')' => toks.push(Tok::RParen),
            b',' => toks.push(Tok::Comma),
            b'|' => toks.push(Tok::Or),
            b'&' => toks.push(Tok::And),
            b'+' => toks.push(Tok::Plus),
            b'-' => toks.push(Tok::Minus),
            b'~' | b'!' => toks.push(Tok::Not),
            _ => return None,
        }
        i += 1;
    }
    let mut pos = 0usize;

    fn const_ident(name: &str) -> Option<u32> {
        Some(match name {
            "GPIO_MODE_NATIVE" => 0,
            "GPIO_MODE_GPIO" | "GPIO_MODE_NONE" => 1,
            "GPIO_DIR_OUTPUT" => 0,
            "GPIO_DIR_INPUT" => 1,
            "GPIO_NO_INVERT" => 0,
            "GPIO_INVERT" => 1,
            "GPIO_IRQ_EDGE" => 0,
            "GPIO_IRQ_LEVEL" => 1,
            "GPI_LEVEL" => 1 << 30,
            "GPO_LEVEL_LOW" => 0,
            "GPO_LEVEL_HIGH" => 1 << 31,
            "GPIO_PULL_NONE" | "GPIO_PULL_PULL_NONE" => 0,
            "GPIO_PULL_DOWN" | "GPIO_PULL_PULL_DOWN" => 1,
            "GPIO_PULL_UP" | "GPIO_PULL_PULL_UP" => 2,
            "GPIO_SENSE_ENABLE" => 0,
            "GPIO_SENSE_DISABLE" => 4,
            "GPIO_OWNER_ACPI" => 0,
            "GPIO_OWNER_GPIO" => 1,
            "GPIO_ROUTE_SCI" => 0,
            "GPIO_ROUTE_SMI" => 1,
            "GPIO_IRQ_DISABLE" => 0,
            "GPIO_IRQ_ENABLE" => 1,
            "GPO_NO_BLINK" => 0,
            "GPO_BLINK" => 1,
            "GPIO_RESET_PWROK" => 0,
            "GPIO_RESET_RSMRST" => 1,
            "GPIO_PIRQ_APIC_MASK" => 0,
            "GPIO_PIRQ_APIC_ROUTE" => 1,
            "PAD_CFG0_TX_STATE" => 1 << 0,
            "PAD_CFG0_RX_STATE" => 1 << 1,
            "PAD_CFG0_TX_DISABLE" => 1 << 8,
            "PAD_CFG0_RX_DISABLE" => 1 << 9,
            "PAD_CFG0_RX_POL_INVERT" => 1 << 23,
            "PAD_CFG0_RX_POL_NONE" => 0,
            "PAD_CFG0_PREGFRXSEL" => 1 << 24,
            "PAD_CFG0_LOGICAL_RESET_PWROK" => 0,
            "PAD_CFG0_LOGICAL_RESET_DEEP" => 1 << 30,
            "PAD_CFG0_LOGICAL_RESET_PLTRST" => 2 << 30,
            "PAD_CFG0_LOGICAL_RESET_RSMRST" | "PAD_CFG0_LOGICAL_RESET_GLBRST" => 3 << 30,
            "PAD_CFG0_MODE_GPIO" => 0,
            "PAD_CFG0_MODE_NF1" => 1 << 10,
            "PAD_CFG0_MODE_NF2" => 2 << 10,
            "PAD_CFG0_MODE_NF3" => 3 << 10,
            "PAD_CFG0_MODE_NF4" => 4 << 10,
            "PAD_CFG0_MODE_NF5" => 5 << 10,
            "PAD_CFG0_MODE_NF6" => 6 << 10,
            "PAD_CFG0_MODE_NF7" => 7 << 10,
            "PAD_CFG0_ROUTE_NMI" => 1 << 17,
            "PAD_CFG0_ROUTE_SMI" => 1 << 18,
            "PAD_CFG0_ROUTE_SCI" => 1 << 19,
            "PAD_CFG0_ROUTE_IOAPIC" => 1 << 20,
            "PAD_CFG0_TRIG_LEVEL" => 0,
            "PAD_CFG0_TRIG_EDGE_SINGLE" => 1 << 25,
            "PAD_CFG0_TRIG_OFF" => 2 << 25,
            "PAD_CFG0_TRIG_EDGE_BOTH" => 3 << 25,
            "PAD_CFG0_NAFVWE_ENABLE" => 1 << 27,
            "PAD_CFG0_RXRAW1_MASK" => 1 << 28,
            "PAD_CFG0_RXPADSTSEL_MASK" => 1 << 29,
            "PAD_CFG0_BUF_NO_DISABLE" => 0,
            "PAD_CFG0_BUF_TX_DISABLE" => 1 << 8,
            "PAD_CFG0_BUF_RX_DISABLE" => 1 << 9,
            "PAD_CFG0_BUF_TX_RX_DISABLE" => (1 << 8) | (1 << 9),
            "PAD_CFG1_PULL_NONE" => 0,
            "PAD_CFG1_PULL_DN_5K" => 0x2 << 10,
            "PAD_CFG1_PULL_DN_20K" => 0x4 << 10,
            "PAD_CFG1_PULL_UP_1K" => 0x9 << 10,
            "PAD_CFG1_PULL_UP_5K" => 0xa << 10,
            "PAD_CFG1_PULL_UP_2K" => 0xb << 10,
            "PAD_CFG1_PULL_UP_20K" => 0xc << 10,
            "PAD_CFG1_PULL_UP_667" => 0xd << 10,
            "PAD_CFG1_PULL_NATIVE" => 0xf << 10,
            "PAD_CFG1_TOL_1V8" => 1 << 25,
            "PAD_CFG_OWN_GPIO_DRIVER" => 1 << 4,
            "PAD_CFG_OWN_GPIO_ACPI" => 0,
            "GPIO_OUTPUT_OUT_HIGH" => (1 << 23) | (1 << 22),
            "GPIO_OUTPUT_OUT_LOW" => 1 << 23,
            "GPIO_PULLUP_ENABLE" => 1 << 20,
            "GPIO_PULLDOWN_ENABLE" => 1 << 21,
            "GPIO_PULL_MASK" => (1 << 20) | (1 << 21),
            "GPIO_OUTPUT_VALUE" => 1 << 22,
            "GPIO_OUTPUT_ENABLE" => 1 << 23,
            "GPIO_TRIGGER_EDGE" => 0,
            "GPIO_TRIGGER_LEVEL" => 1 << 8,
            "GPIO_ACTIVE_HIGH" => 0,
            "GPIO_ACTIVE_LOW" => 1 << 9,
            "GPIO_ACTIVE_BOTH" => 2 << 9,
            "GPIO_INT_ENABLE_STATUS" => 1 << 11,
            "GPIO_INT_ENABLE_DELIVERY" => 1 << 12,
            "GPIO_WAKE_S0i3" => 1 << 13,
            "GPIO_WAKE_S3" => 1 << 14,
            "GPIO_WAKE_S4_S5" => 1 << 15,
            "GPIO_FLAG_EVENT_TRIGGER_LEVEL" => 1 << 0,
            "GPIO_FLAG_EVENT_TRIGGER_EDGE" => 0,
            "GPIO_FLAG_EVENT_ACTIVE_HIGH" => 1 << 1,
            "GPIO_FLAG_EVENT_ACTIVE_LOW" => 0,
            "GPIO_FLAG_SCI" => 1 << 2,
            "GPIO_FLAG_SMI" => 1 << 3,
            _ => return None,
        })
    }

    fn parse_expr(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        parse_or(toks, pos)
    }
    fn parse_or(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        let mut v = parse_and(toks, pos)?;
        while matches!(toks.get(*pos), Some(Tok::Or)) {
            *pos += 1;
            v |= parse_and(toks, pos)?;
        }
        Some(v)
    }
    fn parse_and(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        let mut v = parse_shift(toks, pos)?;
        while matches!(toks.get(*pos), Some(Tok::And)) {
            *pos += 1;
            v &= parse_shift(toks, pos)?;
        }
        Some(v)
    }
    fn parse_shift(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        let mut v = parse_add(toks, pos)?;
        loop {
            match toks.get(*pos) {
                Some(Tok::Shl) => {
                    *pos += 1;
                    let r = parse_add(toks, pos)?;
                    v = v.wrapping_shl(r);
                }
                Some(Tok::Shr) => {
                    *pos += 1;
                    let r = parse_add(toks, pos)?;
                    v = v.wrapping_shr(r);
                }
                _ => break,
            }
        }
        Some(v)
    }
    fn parse_add(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        let mut v = parse_unary(toks, pos)?;
        loop {
            match toks.get(*pos) {
                Some(Tok::Plus) => {
                    *pos += 1;
                    v = v.wrapping_add(parse_unary(toks, pos)?);
                }
                Some(Tok::Minus) => {
                    *pos += 1;
                    v = v.wrapping_sub(parse_unary(toks, pos)?);
                }
                _ => break,
            }
        }
        Some(v)
    }
    fn parse_unary(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        if matches!(toks.get(*pos), Some(Tok::Not)) {
            *pos += 1;
            // `!!v` and `~v` both reducible for boolean/bit ops in coreboot.
            let inner = parse_unary(toks, pos)?;
            return Some(!inner);
        }
        parse_primary(toks, pos)
    }
    fn parse_primary(toks: &[Tok], pos: &mut usize) -> Option<u32> {
        match toks.get(*pos).cloned() {
            Some(Tok::Num(v)) => {
                *pos += 1;
                Some(v)
            }
            Some(Tok::LParen) => {
                *pos += 1;
                let v = parse_expr(toks, pos)?;
                if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                    return None;
                }
                *pos += 1;
                Some(v)
            }
            Some(Tok::Ident(name)) => {
                *pos += 1;
                if matches!(toks.get(*pos), Some(Tok::LParen)) {
                    *pos += 1;
                    let mut args: Vec<u32> = Vec::new();
                    let mut arg_idents: Vec<String> = Vec::new();
                    if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                        loop {
                            // Try numeric expr; for name arguments capture raw identifier.
                            let save = *pos;
                            if let Some(Tok::Ident(id)) = toks.get(*pos).cloned() {
                                if matches!(toks.get(*pos + 1), Some(Tok::Comma | Tok::RParen)) {
                                    arg_idents.push(id);
                                    *pos += 1;
                                } else {
                                    *pos = save;
                                    args.push(parse_expr(toks, pos)?);
                                    arg_idents.push(String::new());
                                }
                            } else {
                                args.push(parse_expr(toks, pos)?);
                                arg_idents.push(String::new());
                            }
                            if matches!(toks.get(*pos), Some(Tok::Comma)) {
                                *pos += 1;
                                continue;
                            }
                            break;
                        }
                    }
                    if !matches!(toks.get(*pos), Some(Tok::RParen)) {
                        return None;
                    }
                    *pos += 1;
                    let name_arg = |i: usize| -> Option<String> {
                        if let Some(s) = arg_idents.get(i) {
                            if !s.is_empty() {
                                return Some(s.clone());
                            }
                        }
                        args.get(i).and_then(|_| None)
                    };
                    let num_arg = |i: usize| -> Option<u32> { args.get(i).copied() };
                    return match name.as_str() {
                        "PAD_FUNC" | "PAD_CFG0_MODE_FUNC" => {
                            let n = num_arg(0)?;
                            Some(n << 10)
                        }
                        "PAD_RESET" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "PWROK" => 0,
                                "DEEP" => 1 << 30,
                                "PLTRST" => 2 << 30,
                                "RSMRST" | "GLBRST" => 3 << 30,
                                _ => return None,
                            })
                        }
                        "PAD_TRIG" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "LEVEL" => 0,
                                "EDGE_SINGLE" => 1 << 25,
                                "OFF" => 2 << 25,
                                "EDGE_BOTH" => 3 << 25,
                                _ => return None,
                            })
                        }
                        "PAD_IRQ_ROUTE" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "NMI" => 1 << 17,
                                "SMI" => 1 << 18,
                                "SCI" => 1 << 19,
                                "IOAPIC" => 1 << 20,
                                _ => return None,
                            })
                        }
                        "PAD_RX_POL" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "NONE" => 0,
                                "INVERT" => 1 << 23,
                                _ => return None,
                            })
                        }
                        "PAD_BUF" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "NO_DISABLE" => 0,
                                "TX_DISABLE" => 1 << 8,
                                "RX_DISABLE" => 1 << 9,
                                "TX_RX_DISABLE" => (1 << 8) | (1 << 9),
                                _ => return None,
                            })
                        }
                        "PAD_PULL" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "NONE" => 0,
                                "DN_5K" => 0x2 << 10,
                                "DN_20K" => 0x4 << 10,
                                "UP_1K" => 0x9 << 10,
                                "UP_5K" => 0xa << 10,
                                "UP_2K" => 0xb << 10,
                                "UP_20K" => 0xc << 10,
                                "UP_667" | "UP_1K_2K" => 0xd << 10,
                                "NATIVE" => 0xf << 10,
                                _ => return None,
                            })
                        }
                        "PAD_CFG_OWN_GPIO" => {
                            let s = name_arg(0)?;
                            Some(match s.as_str() {
                                "DRIVER" => 1 << 4,
                                "ACPI" => 0,
                                _ => return None,
                            })
                        }
                        "PAD_IOSSTATE" | "PAD_IOSTERM" | "PAD_LOCK" => Some(0),
                        _ => None,
                    };
                }
                const_ident(&name)
            }
            _ => None,
        }
    }

    let v = parse_expr(&toks, &mut pos)?;
    if pos != toks.len() {
        return None;
    }
    Some(v)
}

fn find_macro_call<'a>(text: &'a str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut search = 0usize;
    let bytes = text.as_bytes();
    while let Some(rel) = text[search..].find(name) {
        let idx = search + rel;
        let before_ok = idx == 0 || {
            let p = bytes[idx - 1];
            !(p.is_ascii_alphanumeric() || p == b'_')
        };
        let after = idx + name.len();
        if before_ok && after < bytes.len() && bytes[after] == b'(' {
            let mut depth = 0i32;
            let mut close = None;
            for (j, ch) in text[after..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(after + j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(close) = close {
                out.push(text[after + 1..close].trim().to_string());
                search = close + 1;
                continue;
            }
        }
        search = idx + name.len();
    }
    out
}

fn decode_intel_raw_dw0_dw1(d0_expr: &str, d1_expr: &str) -> (Option<u32>, Option<u32>) {
    let d0_eval = eval_c_expr(d0_expr);
    let d1_eval = eval_c_expr(d1_expr);
    if let (Some(d0), Some(d1)) = (d0_eval, d1_eval) {
        return (Some(d0), Some(d1));
    }
    // Fallback: reconstruct known fields from sub-macro calls when the full
    // expression contains an unknown macro (e.g. IOSSTATE/IOSTERM tokens).
    let mut d0 = 0u32;
    let mut have_d0 = false;
    for a in find_macro_call(d0_expr, "PAD_FUNC") {
        let t = a.trim();
        let m = match t {
            "GPIO" => 0,
            x if x.starts_with("NF") && x[2..].chars().all(|c| c.is_ascii_digit()) => {
                x[2..].parse::<u32>().unwrap_or(0)
            }
            _ => 0,
        };
        d0 |= m << 10;
        have_d0 = true;
    }
    for a in find_macro_call(d0_expr, "PAD_RESET") {
        let b = match a.trim() {
            "DEEP" => 1,
            "PLTRST" => 2,
            "RSMRST" | "GLBRST" => 3,
            _ => 0,
        };
        d0 |= b << 30;
        have_d0 = true;
    }
    for a in find_macro_call(d0_expr, "PAD_TRIG") {
        let b = match a.trim() {
            "EDGE_SINGLE" => 1,
            "OFF" => 2,
            "EDGE_BOTH" => 3,
            _ => 0,
        };
        d0 |= b << 25;
        have_d0 = true;
    }
    for a in find_macro_call(d0_expr, "PAD_IRQ_ROUTE") {
        let b = match a.trim() {
            "NMI" => 1 << 17,
            "SMI" => 1 << 18,
            "SCI" => 1 << 19,
            "IOAPIC" => 1 << 20,
            _ => 0,
        };
        d0 |= b;
        have_d0 = true;
    }
    for a in find_macro_call(d0_expr, "PAD_RX_POL") {
        if a.trim() == "INVERT" {
            d0 |= 1 << 23;
        }
        have_d0 = true;
    }
    for a in find_macro_call(d0_expr, "PAD_BUF") {
        let b = match a.trim() {
            "TX_DISABLE" => 1 << 8,
            "RX_DISABLE" => 1 << 9,
            "TX_RX_DISABLE" => (1 << 8) | (1 << 9),
            _ => 0,
        };
        d0 |= b;
        have_d0 = true;
    }
    if d0_expr.contains("PAD_CFG0_TX_STATE") && !d0_expr.contains("PAD_CFG0_TX_STATE_BIT") {
        d0 |= 1;
        have_d0 = true;
    }
    if d0_expr.contains("PAD_CFG0_NAFVWE_ENABLE") {
        d0 |= 1 << 27;
    }
    if d0_expr.contains("PAD_CFG0_RXRAW1_MASK") {
        d0 |= 1 << 28;
    }
    let mut d1 = 0u32;
    let mut have_d1 = false;
    for a in find_macro_call(d1_expr, "PAD_PULL") {
        let b = match a.trim() {
            "DN_5K" => 0x2,
            "DN_20K" => 0x4,
            "UP_1K" => 0x9,
            "UP_5K" => 0xa,
            "UP_2K" => 0xb,
            "UP_20K" => 0xc,
            "UP_667" | "UP_1K_2K" => 0xd,
            "NATIVE" => 0xf,
            _ => 0,
        };
        d1 |= b << 10;
        have_d1 = true;
    }
    for a in find_macro_call(d1_expr, "PAD_CFG_OWN_GPIO") {
        if a.trim() == "DRIVER" {
            d1 |= 1 << 4;
        }
        have_d1 = true;
    }
    if d1_expr.contains("PAD_CFG1_TOL_1V8") {
        d1 |= 1 << 25;
    }
    (have_d0.then_some(d0), have_d1.then_some(d1))
}

fn decode_intel_dw(d0: u32, d1: u32) -> (String, Option<String>, Option<String>, Option<String>, Option<String>, Option<bool>, Option<String>, Option<String>, Option<String>) {
    let mode_num = (d0 >> 10) & 0xF;
    let mode = if mode_num == 0 {
        "GPIO".to_string()
    } else {
        format!("NF{mode_num}")
    };
    let reset = match (d0 >> 30) & 3 {
        0 => "PWROK",
        1 => "DEEP",
        2 => "PLTRST",
        _ => "RSMRST",
    }
    .to_string();
    let tx_dis = d0 & (1 << 8) != 0;
    let rx_dis = d0 & (1 << 9) != 0;
    let direction = (mode_num == 0).then(|| {
        if tx_dis && rx_dis {
            "NONE"
        } else if tx_dis {
            "IN"
        } else if rx_dis {
            "OUT"
        } else {
            "INOUT"
        }
        .to_string()
    });
    let level = if mode_num == 0 && direction.as_deref() != Some("IN") && direction.as_deref() != Some("NONE") {
        Some(if d0 & 1 != 0 { "HIGH" } else { "LOW" }.to_string())
    } else {
        None
    };
    let invert = Some(d0 & (1 << 23) != 0);
    let trigger = match (d0 >> 25) & 3 {
        0 => "LEVEL",
        1 => "EDGE_SINGLE",
        2 => "OFF",
        _ => "EDGE_BOTH",
    }
    .to_string();
    let route_bits = (d0 >> 17) & 0xF;
    let interrupt = if route_bits == 0 {
        "NONE".to_string()
    } else {
        let mut routes = Vec::new();
        if route_bits & 1 != 0 { routes.push("NMI"); }
        if route_bits & 2 != 0 { routes.push("SMI"); }
        if route_bits & 4 != 0 { routes.push("SCI"); }
        if route_bits & 8 != 0 { routes.push("APIC"); }
        if routes.len() > 1 { "DUAL_ROUTE".to_string() } else { routes[0].to_string() }
    };
    let pull = match (d1 >> 10) & 0xF {
        0 => "NONE",
        2 => "DN_5K",
        4 => "DN_20K",
        9 => "UP_1K",
        10 => "UP_5K",
        11 => "UP_2K",
        12 => "UP_20K",
        13 => "UP_667",
        15 => "NATIVE",
        _ => "UNKNOWN",
    }
    .to_string();
    (mode, direction, level, Some(reset), Some(trigger), invert, Some(interrupt), Some(pull), None)
}

fn decode_amd_control(ctrl_expr: &str, flags_expr: Option<&str>) -> (Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<bool>, Option<String>) {
    let ctrl = eval_c_expr(ctrl_expr);
    let flags = flags_expr.and_then(eval_c_expr).unwrap_or(0);
    let mut pull = None;
    let mut direction = None;
    let mut level = None;
    let mut trigger = None;
    let mut invert = None;
    if let Some(v) = ctrl {
        let pu = v & (1 << 20) != 0;
        let pd = v & (1 << 21) != 0;
        pull = Some(if pu && !pd {
            "UP"
        } else if pd && !pu {
            "DOWN"
        } else if pu && pd {
            "BOTH"
        } else {
            "NONE"
        }
        .to_string());
        let oe = v & (1 << 23) != 0;
        direction = Some(if oe { "OUT" } else { "IN" }.to_string());
        if oe {
            level = Some(if v & (1 << 22) != 0 { "HIGH" } else { "LOW" }.to_string());
        }
        let trig_level = v & (1 << 8) != 0;
        let active_low = v & (1 << 9) != 0;
        trigger = Some(if trig_level { "LEVEL" } else { "EDGE" }.to_string());
        invert = Some(active_low);
    } else {
        // Recognize symbolic constants in macro expressions.
        if ctrl_expr.contains("GPIO_OUTPUT_OUT_HIGH") {
            direction = Some("OUT".into());
            level = Some("HIGH".into());
        } else if ctrl_expr.contains("GPIO_OUTPUT_OUT_LOW") {
            direction = Some("OUT".into());
            level = Some("LOW".into());
        } else if ctrl_expr.contains("GPIO_TRIGGER_") || ctrl_expr.contains("PAD_TRIGGER(") {
            direction = Some("IN".into());
        }
        if ctrl_expr.contains("PULL_UP") || ctrl_expr.contains("GPIO_PULLUP_ENABLE") {
            pull = Some("UP".into());
        } else if ctrl_expr.contains("PULL_DOWN") || ctrl_expr.contains("GPIO_PULLDOWN_ENABLE") {
            pull = Some("DOWN".into());
        } else if ctrl_expr.contains("PULL_NONE") {
            pull = Some("NONE".into());
        }
        if ctrl_expr.contains("LEVEL") || ctrl_expr.contains("LEVEL_HIGH") || ctrl_expr.contains("LEVEL_LOW") {
            trigger = Some("LEVEL".into());
        } else if ctrl_expr.contains("EDGE") {
            trigger = Some("EDGE".into());
        }
        if ctrl_expr.contains("LEVEL_LOW") || ctrl_expr.contains("EDGE_LOW") || ctrl_expr.contains("ACTIVE_LOW") {
            invert = Some(true);
        } else if ctrl_expr.contains("LEVEL_HIGH") || ctrl_expr.contains("EDGE_HIGH") || ctrl_expr.contains("ACTIVE_HIGH") {
            invert = Some(false);
        }
    }
    let interrupt = if flags & (1 << 2) != 0 {
        Some("SCI".into())
    } else if flags & (1 << 3) != 0 {
        Some("SMI".into())
    } else {
        None
    };
    let _ = trigger.as_ref();
    (pull, direction, level, trigger, interrupt, invert, ctrl.map(|v| format!("0x{v:08x}")))
}

/// Parse Lynx Point LP `mainboard_lp_gpio_map[]` (macros `LP_GPIO_*` and
/// designated initializers `[n] = { .conf0 = ... }`).
fn parse_lynxpoint_lp_map(text: &str) -> Vec<CorebootLpPin> {
    let clean = strip_c_comments(text);
    let Some(marker) = clean.find("mainboard_lp_gpio_map") else {
        return Vec::new();
    };
    let Some(brace_rel) = clean[marker..].find('{') else {
        return Vec::new();
    };
    let brace = marker + brace_rel;
    let mut depth = 0i32;
    let mut end = None;
    for (j, ch) in clean[brace..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(brace + j);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(end) = end else {
        return Vec::new();
    };
    let body = &clean[brace + 1..end];
    let items = split_top_level_commas(body);
    let mut out = Vec::new();
    let mut next_pin = 0usize;

    let apply_lp_macro = |name: &str, pin: usize, out: &mut Vec<CorebootLpPin>| -> bool {
        if name == "LP_GPIO_END" {
            return true;
        }
        let mut p = CorebootLpPin {
            pin,
            conf0: None,
            conf1: None,
            owner: None,
            route: None,
            irqen: None,
            reset: None,
            blink: None,
            pirq: None,
            mode: None,
            direction: None,
            level: None,
            invert: None,
            trigger: None,
            pull: None,
            sense: None,
            raw: String::new(),
        };
        let apply = |p: &mut CorebootLpPin, conf0: u32, conf1: u32, owner: u8, route: u8, irqen: u8, blink: u8, pirq: u8, reset: u8, raw: &str| {
            p.conf0 = Some(conf0);
            p.conf1 = Some(conf1);
            p.owner = Some(if owner == 0 { "ACPI" } else { "GPIO" }.to_string());
            p.route = Some(if route == 0 { "SCI" } else { "SMI" }.to_string());
            p.irqen = Some(irqen != 0);
            p.reset = Some(if reset == 0 { "PWROK" } else { "RSMRST" }.to_string());
            p.blink = Some(blink != 0);
            p.pirq = Some(pirq != 0);
            let mode_num = conf0 & 1;
            p.mode = Some(if mode_num == 0 { "NATIVE" } else { "GPIO" }.to_string());
            p.direction = (mode_num == 1).then(|| if conf0 & (1 << 2) != 0 { "IN" } else { "OUT" }.to_string());
            p.level = if mode_num == 1 && conf0 & (1 << 2) == 0 {
                Some(if conf0 & (1 << 31) != 0 { "HIGH" } else { "LOW" }.to_string())
            } else {
                None
            };
            p.invert = Some(conf0 & (1 << 3) != 0);
            p.trigger = Some(if conf0 & (1 << 4) != 0 { "LEVEL" } else { "EDGE" }.to_string());
            p.pull = Some(match conf1 & 0x3 {
                1 => "DOWN",
                2 => "UP",
                _ => "NONE",
            }.to_string());
            p.sense = Some(if conf1 & (1 << 2) != 0 { "DISABLE" } else { "ENABLE" }.to_string());
            p.raw = raw.to_string();
        };
        match name {
            "LP_GPIO_NATIVE" => apply(&mut p, 0, 0, 1, 0, 0, 0, 0, 0, name),
            "LP_GPIO_UNUSED" => apply(&mut p, 0x5, 0x4, 1, 0, 0, 0, 0, 0, name),
            "LP_GPIO_ACPI_SCI" => apply(&mut p, 0xd, 0, 0, 0, 0, 0, 0, 0, name),
            "LP_GPIO_ACPI_SMI" => apply(&mut p, 0xd, 0, 0, 1, 0, 0, 0, 0, name),
            "LP_GPIO_INPUT" => apply(&mut p, 0x5, 0, 1, 0, 0, 0, 0, 0, name),
            "LP_GPIO_INPUT_INVERT" => apply(&mut p, 0xd, 0, 1, 0, 0, 0, 0, 0, name),
            "LP_GPIO_IRQ_EDGE" => apply(&mut p, 0x5, 0, 1, 0, 1, 0, 0, 0, name),
            "LP_GPIO_IRQ_LEVEL" => apply(&mut p, 0x15, 0, 1, 0, 1, 0, 0, 0, name),
            "LP_GPIO_PIRQ" => apply(&mut p, 0x5, 0, 1, 0, 0, 0, 1, 0, name),
            "LP_GPIO_PIRQ_INVERT" => apply(&mut p, 0xd, 0, 1, 0, 0, 0, 1, 0, name),
            "LP_GPIO_OUT_HIGH" => apply(&mut p, 0x8000_0001, 0x4, 1, 0, 0, 0, 0, 0, name),
            "LP_GPIO_OUT_LOW" => apply(&mut p, 0x1, 0x4, 1, 0, 0, 0, 0, 0, name),
            _ => return false,
        }
        out.push(p);
        true
    };

    for item in items {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("LP_GPIO_") {
            if t == "LP_GPIO_END" {
                break;
            }
            if !apply_lp_macro(t, next_pin, &mut out) {
                break;
            }
            next_pin += 1;
            continue;
        }
        if let Some(rest) = t.strip_prefix('[') {
            if let Some((idx_s, init)) = rest.split_once('=') {
                let idx_s = idx_s.trim().trim_end_matches(']').trim();
                let pin: usize = if let Some(hex) = idx_s.strip_prefix("0x").or_else(|| idx_s.strip_prefix("0X")) {
                    usize::from_str_radix(hex, 16).ok().unwrap_or(next_pin)
                } else {
                    idx_s.parse().unwrap_or(next_pin)
                };
                let body = init.trim().trim_start_matches('{').trim_end_matches('}');
                let mut p = CorebootLpPin {
                    pin,
                    conf0: None,
                    conf1: None,
                    owner: None,
                    route: None,
                    irqen: None,
                    reset: None,
                    blink: None,
                    pirq: None,
                    mode: None,
                    direction: None,
                    level: None,
                    invert: None,
                    trigger: None,
                    pull: None,
                    sense: None,
                    raw: String::new(),
                };
                let mut conf0 = 0u32;
                let mut conf1 = 0u32;
                let mut owner = 1u8;
                let mut route = 0u8;
                let mut irqen = 0u8;
                let mut reset = 0u8;
                let mut blink = 0u8;
                let mut pirq = 0u8;
                for field in body.split(',') {
                    let f = field.trim();
                    let Some((k, v)) = f.split_once('=') else { continue };
                    let k = k.trim().trim_start_matches('.');
                    let v = v.trim();
                    let val = eval_c_expr(v).unwrap_or(0);
                    match k {
                        "conf0" => conf0 = val,
                        "conf1" => conf1 = val,
                        "owner" => owner = val as u8,
                        "route" => route = val as u8,
                        "irqen" => irqen = val as u8,
                        "reset" => reset = val as u8,
                        "blink" => blink = val as u8,
                        "pirq" => pirq = val as u8,
                        _ => {}
                    }
                }
                p.conf0 = Some(conf0);
                p.conf1 = Some(conf1);
                p.owner = Some(if owner == 0 { "ACPI" } else { "GPIO" }.to_string());
                p.route = Some(if route == 0 { "SCI" } else { "SMI" }.to_string());
                p.irqen = Some(irqen != 0);
                p.reset = Some(if reset == 0 { "PWROK" } else { "RSMRST" }.to_string());
                p.blink = Some(blink != 0);
                p.pirq = Some(pirq != 0);
                let mode_num = conf0 & 1;
                p.mode = Some(if mode_num == 0 { "NATIVE" } else { "GPIO" }.to_string());
                p.direction = (mode_num == 1).then(|| if conf0 & (1 << 2) != 0 { "IN" } else { "OUT" }.to_string());
                p.level = if mode_num == 1 && conf0 & (1 << 2) == 0 {
                    Some(if conf0 & (1 << 31) != 0 { "HIGH" } else { "LOW" }.to_string())
                } else {
                    None
                };
                p.invert = Some(conf0 & (1 << 3) != 0);
                p.trigger = Some(if conf0 & (1 << 4) != 0 { "LEVEL" } else { "EDGE" }.to_string());
                p.pull = Some(match conf1 & 0x3 {
                    1 => "DOWN",
                    2 => "UP",
                    _ => "NONE",
                }.to_string());
                p.sense = Some(if conf1 & (1 << 2) != 0 { "DISABLE" } else { "ENABLE" }.to_string());
                p.raw = t.to_string();
                out.push(p);
                next_pin = pin + 1;
                continue;
            }
        }
        // Bare struct initializer `{ .conf0 = ..., ... }` is not supported
        // without an index; stop to avoid fabricating pin numbers.
        break;
    }
    out
}

/// Parse `PAD_CFG_*`, `PAD_G*`, `PAD_NF*`, `PAD_NC` macros from coreboot
/// `gpio.c` sources (Intel FSP/modern and AMD `soc_amd_gpio`).
fn parse_pad_cfg_macros(text: &str, is_amd_source: bool) -> Vec<CorebootMacroPin> {
    let clean = strip_c_comments(text);
    let mut out = Vec::new();
    let prefixes = [
        "_PAD_CFG_STRUCT_LOCK(",
        "_PAD_CFG_STRUCT_3(",
        "_PAD_CFG_STRUCT(",
        "PAD_CFG_",
        "PAD_GPO(",
        "PAD_GPI(",
        "PAD_SCI(",
        "PAD_SMI(",
        "PAD_INT(",
        "PAD_WAKE(",
        "PAD_DEBOUNCE(",
        "PAD_NFO(",
        "PAD_NF(",
        "PAD_NF_SCI(",
        "PAD_NC(",
        "PAD_FUNC(",
    ];
    let bytes = clean.as_bytes();
    let mut idx = 0usize;
    while idx < clean.len() {
        let rest = &clean[idx..];
        let Some(prefix) = prefixes.iter().find(|p| rest.starts_with(**p)) else {
            idx += 1;
            continue;
        };
        if idx > 0 {
            let prev = bytes[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                idx += 1;
                continue;
            }
        }
        let Some(open_rel) = rest.find('(') else {
            idx += 1;
            continue;
        };
        if open_rel > prefix.len() + 8 {
            idx += 1;
            continue;
        }
        let open = idx + open_rel;
        let mut depth = 0i32;
        let mut close = None;
        for (j, ch) in clean[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + j);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            idx += 1;
            continue;
        };
        let macro_name = clean[idx..open].trim().to_string();
        let inner = &clean[open + 1..close];
        let args = split_top_level_commas(inner);
        if args.is_empty() {
            idx = close + 1;
            continue;
        }
        let pad = args[0].trim().to_string();
        if pad.is_empty() {
            idx = close + 1;
            continue;
        }
        let mut mode = None;
        let mut direction = None;
        let mut level = None;
        let mut reset = None;
        let mut pull = None;
        let mut wake = None;
        let mut trigger = None;
        let mut interrupt = None;
        let mut invert = None;
        let mut raw_struct = false;

        let num_hi_lo = |arg: Option<&String>| -> Option<String> {
            arg.map(|s| {
                let t = s.trim();
                if t == "1" || t == "HIGH" || t == "true" {
                    "HIGH".to_string()
                } else {
                    "LOW".to_string()
                }
            })
        };
        let up = macro_name.as_str();
        let arg_str = |i: usize| -> Option<String> { args.get(i).map(|s| s.trim().to_string()) };

        // Handle AMD first for names that overlap (PAD_NF, PAD_NC, PAD_CFG_STRUCT*).
        if is_amd_source {
            match up {
                "PAD_NC" if args.len() == 1 => {
                    mode = Some("GPIO".to_string());
                    direction = Some("IN".to_string());
                    pull = Some("PULL_DOWN".to_string());
                }
                "PAD_NF" if args.len() >= 3 => {
                    mode = Some("NATIVE".to_string());
                    wake = arg_str(1);
                    pull = arg_str(2);
                }
                "PAD_NFO" if args.len() >= 3 => {
                    mode = Some("NATIVE".to_string());
                    wake = arg_str(1);
                    direction = Some("OUT".to_string());
                    level = arg_str(2);
                }
                "PAD_GPI" if args.len() == 2 => {
                    mode = Some("GPIO".to_string());
                    direction = Some("IN".to_string());
                    pull = arg_str(1);
                }
                "PAD_GPO" if args.len() == 2 => {
                    mode = Some("GPIO".to_string());
                    direction = Some("OUT".to_string());
                    level = arg_str(1);
                }
                "PAD_SCI" | "PAD_SMI" if args.len() >= 3 => {
                    mode = Some("GPIO".to_string());
                    direction = Some("IN".to_string());
                    pull = arg_str(1);
                    wake = Some(if up == "PAD_SCI" { "SCI" } else { "SMI" }.to_string());
                    trigger = arg_str(2);
                    invert = arg_str(2).map(|t| t.contains("LOW"));
                }
                "PAD_INT" if args.len() >= 4 => {
                    mode = Some("GPIO".to_string());
                    direction = Some("IN".to_string());
                    pull = arg_str(1);
                    wake = arg_str(2);
                    trigger = arg_str(2);
                    interrupt = Some("APIC".to_string());
                    invert = arg_str(2).map(|t| t.contains("LOW"));
                }
                "PAD_WAKE" | "PAD_WAKE_DEBOUNCE" if args.len() >= 4 => {
                    mode = Some("GPIO".to_string());
                    pull = arg_str(1);
                    trigger = arg_str(2);
                }
                "PAD_DEBOUNCE" if args.len() >= 4 => {
                    mode = Some("GPIO".to_string());
                    pull = arg_str(1);
                }
                "PAD_NF_SCI" if args.len() >= 4 => {
                    mode = Some("NATIVE".to_string());
                    wake = arg_str(1);
                    pull = arg_str(2);
                    trigger = arg_str(3);
                    interrupt = Some("SCI".to_string());
                    invert = arg_str(3).map(|t| t.contains("LOW"));
                }
                "PAD_CFG_STRUCT_FLAGS" | "PAD_CFG_STRUCT" if args.len() >= 3 => {
                    raw_struct = true;
                    let func = args[1].as_str();
                    mode = Some(if func.contains("IOMUX_GPIOxx") {
                        "GPIO".to_string()
                    } else if let Some(f) = func.split("_IOMUX_").nth(1) {
                        format!("NATIVE:{f}")
                    } else {
                        "UNKNOWN".to_string()
                    });
                    let flags_expr = args.get(3).map(|s| s.as_str());
                    let (p, d, l, t, intr, inv, ctrl_raw) =
                        decode_amd_control(&args[2], flags_expr);
                    pull = p;
                    direction = d;
                    level = l;
                    trigger = t;
                    interrupt = intr;
                    invert = inv;
                    if let Some(c) = ctrl_raw {
                        pull = pull.map(|x| format!("{x} ({c})"));
                    }
                }
                _ => {}
            }
        }
        if mode.is_none() && direction.is_none() {
            if is_amd_source && up == "PAD_NC" && args.len() == 1 {
                // handled above
            } else if up == "PAD_NC" {
                if args.len() == 1 {
                    mode = Some("GPIO".to_string());
                    direction = Some("IN".to_string());
                    pull = Some("PULL_DOWN".to_string());
                } else {
                    mode = Some("GPIO".to_string());
                    direction = Some("NONE".to_string());
                    reset = Some("DEEP".to_string());
                    trigger = Some("OFF".to_string());
                    pull = arg_str(1);
                }
            } else if up == "PAD_NC_LOCK" {
                mode = Some("GPIO".to_string());
                direction = Some("NONE".to_string());
                reset = Some("PWROK".to_string());
                trigger = Some("OFF".to_string());
                pull = arg_str(1);
            } else if up == "PAD_GPO" && args.len() == 2 {
                mode = Some("GPIO".to_string());
                direction = Some("OUT".to_string());
                level = arg_str(1);
            } else if up == "PAD_GPI" && args.len() == 2 {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
            } else if up == "PAD_NFO" {
                mode = Some("NATIVE".to_string());
                direction = Some("OUT".to_string());
                level = arg_str(2);
            } else if up == "PAD_SCI" || up == "PAD_SMI" {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                wake = Some(if up == "PAD_SCI" { "SCI" } else { "SMI" }.to_string());
                trigger = arg_str(2);
                invert = arg_str(2).map(|t| t.contains("LOW"));
            } else if up == "PAD_INT" {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                trigger = arg_str(2);
                interrupt = Some("APIC".to_string());
                invert = arg_str(2).map(|t| t.contains("LOW"));
            } else if up == "PAD_WAKE" || up == "PAD_WAKE_DEBOUNCE" {
                mode = Some("GPIO".to_string());
                pull = arg_str(1);
                trigger = arg_str(2);
            } else if up == "PAD_DEBOUNCE" {
                mode = Some("GPIO".to_string());
                pull = arg_str(1);
            } else if up == "PAD_NF" {
                mode = Some("NATIVE".to_string());
                pull = arg_str(2);
                wake = arg_str(1);
            } else if up == "PAD_NF_SCI" {
                mode = Some("NATIVE".to_string());
                wake = Some("SCI".to_string());
                pull = arg_str(2);
                trigger = arg_str(3);
                invert = arg_str(3).map(|t| t.contains("LOW"));
            } else if up == "PAD_CFG_NF"
                || up == "PAD_CFG_NF_1V8"
                || up == "PAD_CFG_NF_IOSSTATE"
                || up == "PAD_CFG_NF_IOSTANDBY_IGNORE"
                || up == "PAD_CFG_NF_IOSSTATE_IOSTERM"
                || up == "PAD_CFG_NF_VWEN"
                || up == "PAD_CFG_NF_OWNERSHIP"
            {
                mode = Some(normalize_native_fn(args.get(3).map(|s| s.trim()).unwrap_or("NATIVE")));
                pull = arg_str(1);
                reset = arg_str(2);
                if up == "PAD_CFG_NF_OWNERSHIP" {
                    trigger = Some("OFF".to_string());
                }
            } else if up == "PAD_CFG_NF_LOCK" {
                mode = Some(normalize_native_fn(args.get(2).map(|s| s.trim()).unwrap_or("NATIVE")));
                pull = arg_str(1);
                reset = Some("PWROK".to_string());
            } else if up == "PAD_CFG_GPO" || up == "PAD_CFG_GPO_GPIO_DRIVER" || up == "PAD_CFG_GPO_IOSSTATE_IOSTERM" {
                mode = Some("GPIO".to_string());
                direction = Some("OUT".to_string());
                level = num_hi_lo(args.get(1));
                reset = arg_str(2);
                pull = if up == "PAD_CFG_GPO" { Some("NONE".to_string()) } else { arg_str(3) };
                trigger = Some("OFF".to_string());
                interrupt = Some("NONE".to_string());
                invert = Some(false);
            } else if up == "PAD_CFG_GPO_LOCK" {
                mode = Some("GPIO".to_string());
                direction = Some("OUT".to_string());
                level = num_hi_lo(args.get(1));
                reset = Some("PWROK".to_string());
                pull = Some("NONE".to_string());
                trigger = Some("OFF".to_string());
                interrupt = Some("NONE".to_string());
                invert = Some(false);
            } else if up == "PAD_CFG_TERM_GPO" {
                mode = Some("GPIO".to_string());
                direction = Some("OUT".to_string());
                level = num_hi_lo(args.get(1));
                pull = arg_str(2);
                reset = arg_str(3);
                trigger = Some("OFF".to_string());
                interrupt = Some("NONE".to_string());
                invert = Some(false);
            } else if up == "PAD_CFG_GPI"
                || up == "PAD_CFG_GPI_GPIO_DRIVER"
                || up == "PAD_CFG_GPIO_DRIVER_HI_Z"
                || up == "PAD_CFG_GPIO_HI_Z"
            {
                mode = Some("GPIO".to_string());
                direction = if up.contains("HI_Z") { Some("NONE".to_string()) } else { Some("IN".to_string()) };
                pull = arg_str(1);
                reset = arg_str(2);
                if up == "PAD_CFG_GPI_GPIO_DRIVER" {
                    trigger = Some("OFF".to_string());
                } else if up == "PAD_CFG_GPI" {
                    trigger = Some("LEVEL".to_string());
                }
                invert = Some(false);
            } else if up == "PAD_CFG_GPI_LOCK" || up == "PAD_CFG_GPI_GPIO_DRIVER_LOCK" {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                reset = Some("PWROK".to_string());
                if up == "PAD_CFG_GPI_GPIO_DRIVER_LOCK" {
                    trigger = Some("OFF".to_string());
                }
                invert = Some(false);
            } else if up == "PAD_CFG_GPI_TRIG_OWN"
                || up == "PAD_CFG_GPI_TRIG_OWN_LOCK"
                || up == "PAD_CFG_GPI_TRIG_IOSSTATE_OWN"
                || up == "PAD_CFG_GPI_TRIG_IOS_OWN"
                || up == "PAD_CFG_GPI_INT"
                || up == "PAD_CFG_GPI_INT_LOCK"
            {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                if up == "PAD_CFG_GPI_INT_LOCK" {
                    reset = Some("PWROK".to_string());
                    trigger = arg_str(2);
                } else {
                    reset = arg_str(2);
                    trigger = arg_str(3);
                }
                invert = Some(false);
            } else if up == "PAD_CFG_GPI_APIC"
                || up == "PAD_CFG_GPI_APIC_DRIVER"
                || up == "PAD_CFG_GPI_APIC_IOS"
                || up == "PAD_CFG_GPI_SMI"
                || up == "PAD_CFG_GPI_SMI_IOS"
                || up == "PAD_CFG_GPI_SCI"
                || up == "PAD_CFG_GPI_SCI_IOS"
                || up == "PAD_CFG_GPI_SCI_DEBEN"
                || up == "PAD_CFG_GPI_NMI"
                || up == "PAD_CFG_GPI_DUAL_ROUTE"
                || up == "PAD_CFG_GPI_DUAL_ROUTE_LOCK"
                || up == "PAD_CFG_GPI_IRQ_WAKE"
            {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                reset = arg_str(2);
                trigger = arg_str(3);
                invert = match arg_str(4).as_deref() {
                    Some("INVERT") => Some(true),
                    Some("NONE") => Some(false),
                    _ => None,
                };
                if up == "PAD_CFG_GPI_IRQ_WAKE" {
                    interrupt = Some("DUAL_ROUTE".to_string());
                } else if up == "PAD_CFG_GPI_SMI_LOW" || up == "PAD_CFG_GPI_SMI_HIGH" {
                    invert = Some(up.ends_with("_LOW"));
                } else {
                    interrupt = Some(if up.contains("APIC") {
                        "APIC"
                    } else if up.contains("SMI") {
                        "SMI"
                    } else if up.contains("SCI") {
                        "SCI"
                    } else if up.contains("NMI") {
                        "NMI"
                    } else {
                        "DUAL_ROUTE"
                    }
                    .to_string());
                }
            } else if up == "PAD_CFG_GPI_IRQ_WAKE_LOCK" {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                reset = Some("PWROK".to_string());
                trigger = arg_str(2);
                invert = match arg_str(3).as_deref() {
                    Some("INVERT") => Some(true),
                    Some("NONE") => Some(false),
                    _ => None,
                };
                interrupt = Some("DUAL_ROUTE".to_string());
            } else if up == "PAD_CFG_GPI_APIC_LOW"
                || up == "PAD_CFG_GPI_APIC_HIGH"
                || up == "PAD_CFG_GPI_APIC_EDGE_LOW"
                || up == "PAD_CFG_GPI_SCI_LOW"
                || up == "PAD_CFG_GPI_SCI_HIGH"
                || up == "PAD_CFG_GPI_SCI_LOW_DEBEN"
                || up == "PAD_CFG_GPI_SCI_HIGH_DEBEN"
                || up == "PAD_CFG_GPI_SMI_LOW"
                || up == "PAD_CFG_GPI_SMI_HIGH"
            {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                reset = arg_str(2);
                trigger = if up == "PAD_CFG_GPI_APIC_LOW" || up == "PAD_CFG_GPI_APIC_HIGH" {
                    Some("LEVEL".to_string())
                } else if up == "PAD_CFG_GPI_APIC_EDGE_LOW" {
                    Some("EDGE_SINGLE".to_string())
                } else {
                    arg_str(3)
                };
                invert = Some(up.ends_with("_LOW") || up.ends_with("_LOW_DEBEN"));
                interrupt = Some(if up.contains("APIC") {
                    "APIC"
                } else if up.contains("SMI") {
                    "SMI"
                } else {
                    "SCI"
                }
                .to_string());
            } else if up == "PAD_CFG_GPI_APIC_LOCK"
                || up == "PAD_CFG_GPI_SCI_LOCK"
                || up == "PAD_CFG_GPI_SCI_LOW_LOCK"
                || up == "PAD_CFG_GPI_SCI_HIGH_LOCK"
            {
                mode = Some("GPIO".to_string());
                direction = Some("IN".to_string());
                pull = arg_str(1);
                reset = Some("PWROK".to_string());
                trigger = arg_str(2);
                if up == "PAD_CFG_GPI_APIC_LOCK" {
                    invert = match arg_str(3).as_deref() {
                        Some("INVERT") => Some(true),
                        Some("NONE") => Some(false),
                        _ => None,
                    };
                } else if up == "PAD_CFG_GPI_SCI_LOCK" {
                    invert = match arg_str(3).as_deref() {
                        Some("INVERT") => Some(true),
                        Some("NONE") => Some(false),
                        _ => None,
                    };
                } else {
                    invert = Some(up.contains("_LOW_LOCK"));
                }
                interrupt = Some(if up.contains("APIC") { "APIC" } else { "SCI" }.to_string());
            } else if up == "PAD_CFG_GPIO_BIDIRECT" || up == "PAD_CFG_GPIO_BIDIRECT_IOS" {
                mode = Some("GPIO".to_string());
                direction = Some("INOUT".to_string());
                level = num_hi_lo(args.get(1));
                pull = arg_str(2);
                reset = arg_str(3);
                trigger = arg_str(4);
            } else if up == "PAD_CFG_GPIO_OWNERSHIP" {
                mode = Some("GPIO".to_string());
                pull = arg_str(1);
                reset = arg_str(2);
                trigger = Some("OFF".to_string());
            } else if up == "_PAD_CFG_STRUCT"
                || up == "_PAD_CFG_STRUCT_LOCK"
                || up == "_PAD_CFG_STRUCT_3"
                || up == "PAD_CFG_STRUCT"
                || up == "PAD_CFG_STRUCT0"
            {
                raw_struct = true;
                if args.len() >= 3 {
                    let (d0, d1) = decode_intel_raw_dw0_dw1(&args[1], &args[2]);
                    if let (Some(d0), Some(d1)) = (d0, d1) {
                        let (m, dir, lvl, rst, trig, inv, intr, pl, _) = decode_intel_dw(d0, d1);
                        mode = Some(m);
                        direction = dir;
                        level = lvl;
                        reset = rst;
                        trigger = trig;
                        invert = inv;
                        interrupt = intr;
                        pull = pl;
                    } else if let Some(d0) = d0 {
                        let (m, dir, lvl, rst, trig, inv, intr, _, _) = decode_intel_dw(d0, 0);
                        mode = Some(m);
                        direction = dir;
                        level = lvl;
                        reset = rst;
                        trigger = trig;
                        invert = inv;
                        interrupt = intr;
                    } else {
                        mode = Some("RAW_STRUCT".to_string());
                    }
                } else {
                    mode = Some("RAW_STRUCT".to_string());
                }
            } else if up.starts_with("PAD_CFG_") {
                mode = Some(format!("MACRO:{up}"));
            }
        }

        out.push(CorebootMacroPin {
            pad,
            macro_name,
            args,
            raw: clean[idx..=close].trim().to_string(),
            mode,
            direction,
            level,
            reset,
            pull,
            wake,
            trigger,
            interrupt,
            invert,
            raw_struct,
        });
        idx = close + 1;
    }
    out
}

fn normalize_native_fn(f: &str) -> String {
    let f = f.trim();
    if let Some(rest) = f.strip_prefix("NF") {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("NF{rest}");
        }
    }
    f.to_string()
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(s[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push(s[start..].trim().to_string());
    }
    out
}

fn parse_hex_u16(s: &str) -> Option<u16> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}

/// Convert PCH pin tables into normalized logical pins. Sparse override entries
/// decode the legacy 6-bit cfg; full_96 entries decode the documented LP
/// conf0/conf1 bit layout from the scanner notes.
pub fn intel_pch_entries_to_normalized(table: &IntelPchPinTable) -> Vec<NormalizedPin> {
    let mut out = Vec::new();
    for e in &table.entries {
        let mut pin = NormalizedPin {
            id: format!("GPIO_{}", e.pin),
            pin: Some(e.pin),
            mode: FieldState::Unknown,
            direction: FieldState::Unknown,
            level: FieldState::Unknown,
            invert: FieldState::Unknown,
            blink: FieldState::Unknown,
            reset: FieldState::Unknown,
            interrupt: FieldState::Unknown,
            trigger: FieldState::Unknown,
            pull: FieldState::Unknown,
            sense: FieldState::Unknown,
            raw: format!(
                "{}@0x{:x}:{}={}",
                table.table_kind, table.section_offset, e.pin, e.config
            ),
            source: format!("{}:{}", table.module, table.table_kind),
        };
        if table.table_kind == "sparse_override" {
            if let Some(cfg) = parse_hex_u16(&e.config) {
                pin.mode = known(if cfg & 0x01 != 0 { "GPIO" } else { "NATIVE" }.to_string());
                pin.direction = known(if cfg & 0x02 != 0 { "IN" } else { "OUT" }.to_string());
                pin.level = known(if cfg & 0x04 != 0 { "HIGH" } else { "LOW" }.to_string());
                pin.invert = known(cfg & 0x08 != 0);
                pin.blink = known(cfg & 0x10 != 0);
                pin.reset = known(if cfg & 0x20 != 0 { "RSMRST" } else { "PWROK" }.to_string());
            }
        } else if table.table_kind == "full_96" {
            if let Some(cfg) = parse_hex_u16(&e.config) {
                // LP mode: bit0 -> conf0[0] GPIO mode, bit1 -> conf0[2] input,
                // bit2 -> conf0[31] level high, bit3 -> conf0[3] invert,
                // bit7 -> conf0[4] IRQ level, bit8 -> conf1[2] sense disable,
                // bits9/10 -> conf1[0]/[1] pull. Bits 4-6 and 11-15 unmapped.
                pin.mode = known(if cfg & 0x01 != 0 { "GPIO" } else { "NATIVE" }.to_string());
                pin.direction = known(if cfg & 0x02 != 0 { "IN" } else { "OUT" }.to_string());
                pin.level = known(if cfg & 0x04 != 0 { "HIGH" } else { "LOW" }.to_string());
                pin.invert = known(cfg & 0x08 != 0);
                pin.blink = FieldState::Unknown;
                pin.reset = FieldState::Unknown;
                pin.interrupt = FieldState::Unknown;
                pin.trigger = known(if cfg & 0x0080 != 0 { "LEVEL" } else { "EDGE" }.to_string());
                pin.sense = known(if cfg & 0x0100 != 0 { "DISABLE" } else { "ENABLE" }.to_string());
                let pull_bits = (cfg >> 9) & 0x3;
                pin.pull = match pull_bits {
                    0 => known("NONE".to_string()),
                    1 => known("DOWN".to_string()),
                    2 => known("UP".to_string()),
                    _ => FieldState::Unknown,
                };
            }
        }
        out.push(pin);
    }
    out
}

/// Legacy PCH register snapshot derived from a stock table, rendered as
/// deterministic 32-bit register writes for the simulator.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LegacyPchRegisterSnapshot {
    pub use_sel: [u32; 3],
    pub io_sel: [u32; 3],
    pub level: [u32; 3],
    pub invert: u32,
    pub blink: u32,
    pub reset: [u32; 3],
    /// Pins explicitly covered by a vendor sparse override entry.
    pub explicit_mask: [u32; 3],
}
impl LegacyPchRegisterSnapshot {
    pub fn from_sparse_entries(entries: &[IntelPchPinEntry]) -> Self {
        let mut snap = Self::default();
        for e in entries {
            if e.pin >= 96 {
                continue;
            }
            let set = e.pin / 32;
            let bit = 1u32 << (e.pin % 32);
            snap.explicit_mask[set] |= bit;
            if e.use_sel == Some(true) {
                snap.use_sel[set] |= bit;
            }
            if e.io_sel == Some(true) {
                snap.io_sel[set] |= bit;
            }
            if e.level == Some(true) {
                snap.level[set] |= bit;
            }
            if e.reset_rsmrst == Some(true) {
                snap.reset[set] |= bit;
            }
            if e.pin < 32 {
                if e.invert == Some(true) {
                    snap.invert |= bit;
                }
                if e.blink == Some(true) {
                    snap.blink |= bit;
                }
            }
        }
        snap
    }

    /// Register trace matching coreboot `setup_pch_gpios()` write order:
    /// level, mode, direction, level again, reset, invert, blink (per set).
    pub fn simulate_register_trace(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut push = |name: String, off: u8, val: u32| {
            out.push((format!("{name} @0x{off:02x}"), format!("0x{val:08x}")));
        };
        const USE_SEL: [u8; 3] = [0x00, 0x30, 0x40];
        const IO_SEL: [u8; 3] = [0x04, 0x34, 0x44];
        const LEVEL: [u8; 3] = [0x0c, 0x38, 0x48];
        const RESET: [u8; 3] = [0x60, 0x64, 0x68];
        for set in 0..3usize {
            if self.explicit_mask[set] == 0 {
                continue;
            }
            let n = set + 1;
            push(format!("GP_LVL{n}"), LEVEL[set], self.level[set]);
            push(format!("GPIO_USE_SEL{n}"), USE_SEL[set], self.use_sel[set]);
            push(format!("GP_IO_SEL{n}"), IO_SEL[set], self.io_sel[set]);
            push(format!("GP_LVL{n}"), LEVEL[set], self.level[set]);
            push(format!("GP_RST_SEL{n}"), RESET[set], self.reset[set]);
            if set == 0 {
                push("GPI_INV".to_string(), 0x2c, self.invert);
                push("GPO_BLINK".to_string(), 0x18, self.blink);
            }
        }
        out
    }
}

/// LP-mode (`full_96`) register snapshot. Each entry is a vendor LP cfg word;
/// simulator replays coreboot `setup_pch_lp_gpios()` conf0/conf1 writes at
/// GPIOBASE+0x100+pin*8 (documented offset difference to vendor 0x1d00 is
/// reported as a warning, not a contradiction).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Full96LpRegisterSnapshot {
    /// Vendor LP cfg words for pins 0..95 (0 when not supplied).
    pub cfgs: Vec<u16>,
    /// Explicitly covered pins (entries observed).
    pub explicit_mask: u128,
}

impl Full96LpRegisterSnapshot {
    pub fn from_entries(entries: &[IntelPchPinEntry]) -> Self {
        let mut snap = Self { cfgs: vec![0; 96], explicit_mask: 0 };
        for e in entries {
            if e.pin < 96 {
                if let Some(cfg) = parse_hex_u16(&e.config) {
                    snap.cfgs[e.pin] = cfg;
                }
                snap.explicit_mask |= 1u128 << e.pin;
            }
        }
        snap
    }

    /// Replay coreboot `setup_pch_lp_gpios()` writes for mapped vendor cfg
    /// bits, then aggregate owner/route/irqen/reset/blink/pirq registers.
    pub fn simulate_register_trace(&self) -> (Vec<(String, String)>, Vec<String>) {
        let mut trace = Vec::new();
        let mut warnings = Vec::new();
        let mut owner = [0u32; 3];
        let mut route = [0u32; 3];
        let mut irqen = [0u32; 3];
        let mut reset = [0u32; 3];
        let mut blink = 0u32;
        let mut pirq2apic = 0u16;
        let mut any = false;
        let mut covered_total = 0usize;
        let mut unmapped_count = 0usize;
        let mut unmapped_mask = 0u16;
        let mut unmapped_samples: BTreeSet<u16> = BTreeSet::new();
        for pin in 0..self.cfgs.len() {
            if self.explicit_mask & (1u128 << pin) == 0 {
                continue;
            }
            any = true;
            covered_total += 1;
            let cfg = self.cfgs[pin];
            let outside = cfg & 0xFF70;
            if outside != 0 {
                unmapped_count += 1;
                unmapped_mask |= outside;
                if unmapped_samples.len() < 8 {
                    unmapped_samples.insert(cfg);
                }
            }
            let mut conf0 = 0u32;
            let mut conf1 = 0u32;
            if cfg & 0x0001 != 0 { conf0 |= 1 << 0; }
            if cfg & 0x0002 != 0 { conf0 |= 1 << 2; }
            if cfg & 0x0004 != 0 { conf0 |= 1 << 31; }
            if cfg & 0x0008 != 0 { conf0 |= 1 << 3; }
            if cfg & 0x0080 != 0 { conf0 |= 1 << 4; }
            if cfg & 0x0100 != 0 { conf1 |= 1 << 2; }
            if cfg & 0x0200 != 0 { conf1 |= 1 << 0; }
            if cfg & 0x0400 != 0 { conf1 |= 1 << 1; }
            let off = 0x100u32 + (pin as u32) * 8;
            trace.push((format!("LP_CONFIG0 pin{pin} @0x{off:04x}"), format!("0x{conf0:08x}")));
            trace.push((format!("LP_CONFIG1 pin{pin} @0x{:04x}", off + 4), format!("0x{conf1:08x}")));
            let set = pin >> 5;
            let bit = 1u32 << (pin % 32);
            let _ = (&mut owner, &mut route, &mut irqen, &mut reset, &mut blink, &mut pirq2apic, set, bit);
        }
        if unmapped_count > 0 {
            let samples: Vec<String> = unmapped_samples
                .iter()
                .map(|c| format!("0x{c:04x}"))
                .collect();
            warnings.push(format!(
                "full_96: {unmapped_count} of {covered_total} pin cfg word(s) contain bits outside the documented LP mapping (ignored bits union 0x{unmapped_mask:04x}; sample cfgs: {}); those bits are not decoded.",
                samples.join(", ")
            ));
        }
        if any {
            warnings.push(
                "full_96 vendor table stores only cfg words; coreboot setup_pch_lp_gpios() aggregation registers (owner/route/irqen/reset/blink/pirq) are not encoded in the vendor table and are replayed as zero."
                    .to_string(),
            );
            warnings.push(
                "Vendor SBPEI consumer writes LP cfg at GPIOBASE+0x1d00+pin*8, whereas coreboot `setup_pch_lp_gpios()` uses GPIOBASE+0x100+pin*8; the simulator replays coreboot offsets and flags the discrepancy rather than asserting a contradiction."
                    .to_string(),
            );
            for set in 0..3usize {
                trace.push((format!("GPIO_OWNER{set} @0x{:02x}", set * 4), format!("0x{:08x}", owner[set])));
                trace.push((format!("GPIO_ROUTE{set} @0x{:02x}", 0x30 + set * 4), format!("0x{:08x}", route[set])));
                trace.push((format!("GPIO_IRQ_IE{set} @0x{:02x}", 0x90 + set * 4), format!("0x{:08x}", irqen[set])));
                trace.push((format!("GPIO_RESET{set} @0x{:02x}", 0x60 + set * 4), format!("0x{:08x}", reset[set])));
            }
            trace.push(("GPIO_BLINK @0x18".to_string(), format!("0x{blink:08x}")));
            trace.push(("GPIO_PIRQ_APIC_EN @0x10".to_string(), format!("0x{pirq2apic:04x}")));
        }
        (trace, warnings)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub kind: String,
    pub confidence: String,
    pub pin: Option<usize>,
    pub pad: String,
    pub field: String,
    pub vendor_value: String,
    pub coreboot_value: String,
    pub detail: String,
    pub related_reports: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoportAuditSummary {
    pub compared_pins: usize,
    pub proved_matches: usize,
    pub proved_mismatches: usize,
    pub unresolved_pins: usize,
    pub findings: Vec<AuditFinding>,
}

fn make_finding(
    pad: &str,
    pin: Option<usize>,
    field: &str,
    vendor: &str,
    coreboot: &str,
    detail: String,
) -> AuditFinding {
    let id = if let Some(p) = pin {
        format!("gpio-mismatch-{p}-{field}")
    } else {
        format!("pad-mismatch-{}-{field}", pad.replace(|c: char| !c.is_ascii_alphanumeric(), "_"))
    };
    AuditFinding {
        id,
        kind: "autoport.gpio_mismatch".to_string(),
        confidence: "proved".to_string(),
        pin,
        pad: pad.to_string(),
        field: field.to_string(),
        vendor_value: vendor.to_string(),
        coreboot_value: coreboot.to_string(),
        detail,
        related_reports: Vec::new(),
    }
}

fn compare_str_field(
    summary: &mut AutoportAuditSummary,
    pad: &str,
    pin: Option<usize>,
    field: &str,
    vendor: Option<&str>,
    coreboot: Option<&str>,
    implicit_default: Option<&str>,
    applicable: bool,
) {
    if !applicable {
        return;
    }
    let Some(v) = vendor else { return };
    let Some(cb) = coreboot.or(implicit_default) else { return };
    if v != cb {
        summary.findings.push(make_finding(
            pad,
            pin,
            field,
            v,
            cb,
            format!("Vendor stock explicitly configures {pad} {field}={v}, but coreboot gpio.c sets {cb}."),
        ));
    } else {
        summary.proved_matches += 1;
    }
}

fn compare_bool_field(
    summary: &mut AutoportAuditSummary,
    pad: &str,
    pin: Option<usize>,
    field: &str,
    vendor: Option<bool>,
    coreboot: Option<bool>,
    implicit_default: Option<bool>,
    applicable: bool,
) {
    if !applicable {
        return;
    }
    let Some(v) = vendor else { return };
    let Some(cb) = coreboot.or(implicit_default) else { return };
    if v != cb {
        summary.findings.push(make_finding(
            pad,
            pin,
            field,
            &v.to_string(),
            &cb.to_string(),
            format!("Vendor stock explicitly configures {pad} {field}={v}, but coreboot gpio.c sets {cb}."),
        ));
    } else {
        summary.proved_matches += 1;
    }
}

fn attach_related_reports(findings: &mut [AuditFinding]) {
    let reports: Vec<String> = [
        "/run/media/julian/ML6/bios-re/findings/bug_candidates.md",
        "/run/media/julian/ML6/bios-re/findings/crosscheck.md",
        "/run/media/julian/ML6/bios-re/findings/smbuspei_rea_analysis.md",
        "/run/media/julian/ML6/bios-re/findings/smbuspei_fib_vs_fid.md",
        "/run/media/julian/ML6/bios-re/findings/peim_dynamic_exec.md",
        "/run/media/julian/ML6/bios-re/findings/decompile_and_emulation_atlas.md",
        "/run/media/julian/ML6/bios-re/findings/emulation_tooling.md",
        "/run/media/julian/ML6/bios-re/findings/cross_vendor_source_code_comparison.md",
        "/run/media/julian/ML6/bios-re/findings/differential.md",
        "/run/media/julian/ML6/bios-re/findings/module_diff.md",
    ]
    .iter()
    .filter(|p| std::path::Path::new(p).exists())
    .map(|s| (*s).to_string())
    .collect();
    for f in findings {
        f.related_reports = reports.clone();
    }
}

fn normalize_cb_pull(p: &str) -> String {
    let t = p.trim();
    let t = t.strip_prefix("PAD_PULL(").and_then(|s| s.strip_suffix(')')).unwrap_or(t);
    let u = t.trim().to_ascii_uppercase();
    match u.as_str() {
        "UP_1K_2K" | "UP_667" => "UP_667".to_string(),
        "PULL_NONE" | "NONE" => "NONE".to_string(),
        "PULL_UP" | "UP" => "UP".to_string(),
        "PULL_DOWN" | "DOWN" => "DOWN".to_string(),
        other => other.trim_start_matches("PULL_").to_string(),
    }
}

fn normalize_vendor_pull(p: &str) -> String {
    let u = p.trim().to_ascii_uppercase();
    match u.as_str() {
        "UP_1K_2K" | "UP_667" => "UP_667".to_string(),
        "NONE" | "" => "NONE".to_string(),
        "UP" => "UP".to_string(),
        "DOWN" => "DOWN".to_string(),
        other => other.to_string(),
    }
}

fn normalize_lp_pull(p: &str) -> String {
    match p.trim().to_ascii_uppercase().as_str() {
        "UP" | "PULL_UP" => "UP".to_string(),
        "DOWN" | "PULL_DOWN" => "DOWN".to_string(),
        _ => "NONE".to_string(),
    }
}

/// Cross-check vendor Intel PCH stock tables against parsed coreboot `gpio.c`.
/// Handles legacy `pch_gpio_map` sparse overrides and Lynx Point LP maps; only
/// compares fields that are meaningful for the pin's mode/direction.
pub fn audit_intel_pch_against_coreboot(
    report: &IntelPchGpioReport,
    coreboot: &CorebootGpioAuditReport,
) -> AutoportAuditSummary {
    let mut summary = AutoportAuditSummary {
        compared_pins: 0,
        proved_matches: 0,
        proved_mismatches: 0,
        unresolved_pins: 0,
        findings: Vec::new(),
    };
    let cb_legacy: BTreeMap<usize, &CorebootLegacyPin> =
        coreboot.legacy_pins.iter().map(|p| (p.pin, p)).collect();
    let cb_lp: BTreeMap<usize, &CorebootLpPin> =
        coreboot.lp_pins.iter().map(|p| (p.pin, p)).collect();
    let legacy_available = !cb_legacy.is_empty();
    let lp_available = !cb_lp.is_empty();
    let has_sparse = report
        .gpio_tables
        .iter()
        .any(|t| t.table_kind == "sparse_override");
    let mut seen: BTreeSet<usize> = BTreeSet::new();

    for table in &report.gpio_tables {
        if table.table_kind == "sparse_override" {
            if !legacy_available {
                summary.unresolved_pins += table.entries.len();
                continue;
            }
            for pin in intel_pch_entries_to_normalized(table) {
                let Some(p) = pin.pin else { continue };
                seen.insert(p);
                summary.compared_pins += 1;
                if p > 75 {
                    summary.unresolved_pins += 1;
                    continue;
                }
                let cb = cb_legacy.get(&p).copied();
                let v_mode = as_str_field(&pin.mode);
                let v_dir = as_str_field(&pin.direction);
                let v_mode_gpio = v_mode == Some("GPIO");
                let v_out = v_mode_gpio && v_dir == Some("OUT");
                let v_in = v_mode_gpio && v_dir == Some("IN");
                let cb_mode_eff = cb.and_then(|c| c.mode.as_deref()).or(Some("NATIVE"));
                let cb_dir_eff = cb.and_then(|c| c.direction.as_deref()).or(Some("OUT"));
                let cb_gpio = cb_mode_eff == Some("GPIO");
                let cb_out = cb_gpio && cb_dir_eff == Some("OUT");
                let cb_in = cb_gpio && cb_dir_eff == Some("IN");
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "mode", v_mode,
                    cb.and_then(|c| c.mode.as_deref()), Some("NATIVE"), true,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "direction", v_dir,
                    cb.and_then(|c| c.direction.as_deref()), Some("OUT"),
                    v_mode_gpio && cb_gpio,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "level", as_str_field(&pin.level),
                    cb.and_then(|c| c.level.as_deref()), Some("LOW"),
                    v_out && cb_out,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "reset", as_str_field(&pin.reset),
                    cb.and_then(|c| c.reset.as_deref()), Some("PWROK"), true,
                );
                let v_inv = match pin.invert { FieldState::Known(b) => Some(b), _ => None };
                compare_bool_field(
                    &mut summary, &pin.id, Some(p), "invert", v_inv,
                    cb.and_then(|c| c.invert), Some(false),
                    v_in && cb_in,
                );
                let v_blink = match pin.blink { FieldState::Known(b) => Some(b), _ => None };
                compare_bool_field(
                    &mut summary, &pin.id, Some(p), "blink", v_blink,
                    cb.and_then(|c| c.blink), Some(false),
                    v_out && cb_out,
                );
            }
        } else if table.table_kind == "full_96" {
            // When both tables are present the vendor only selects full_96 for
            // LP mobile LPC IDs; without runtime LPC ID it is not a proved
            // desktop board map and must stay unresolved.
            if !lp_available || has_sparse {
                summary.unresolved_pins += table.entries.len();
                continue;
            }
            for pin in intel_pch_entries_to_normalized(table) {
                let Some(p) = pin.pin else { continue };
                seen.insert(p);
                summary.compared_pins += 1;
                let Some(cb) = cb_lp.get(&p).copied() else {
                    summary.unresolved_pins += 1;
                    continue;
                };
                let v_mode = as_str_field(&pin.mode);
                let v_dir = as_str_field(&pin.direction);
                let v_mode_gpio = v_mode == Some("GPIO");
                let v_out = v_mode_gpio && v_dir == Some("OUT");
                let v_in = v_mode_gpio && v_dir == Some("IN");
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "mode", v_mode,
                    cb.mode.as_deref(), None, true,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "direction", v_dir,
                    cb.direction.as_deref(), None, v_mode_gpio,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "level", as_str_field(&pin.level),
                    cb.level.as_deref(), None, v_out,
                );
                let v_inv = match pin.invert { FieldState::Known(b) => Some(b), _ => None };
                compare_bool_field(
                    &mut summary, &pin.id, Some(p), "invert", v_inv,
                    cb.invert, None, v_in,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "trigger", as_str_field(&pin.trigger),
                    cb.trigger.as_deref(), None, v_mode_gpio,
                );
                let v_pull = as_str_field(&pin.pull).map(normalize_lp_pull);
                let cb_pull = cb.pull.as_deref().map(normalize_lp_pull);
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "pull", v_pull.as_deref(),
                    cb_pull.as_deref(), None, v_mode_gpio,
                );
                compare_str_field(
                    &mut summary, &pin.id, Some(p), "sense", as_str_field(&pin.sense),
                    cb.sense.as_deref(), None, v_mode_gpio,
                );
                // owner/route/irqen/reset/blink/pirq are not encoded in vendor
                // full_96 cfg words: count as unresolved rather than mismatch.
                summary.unresolved_pins += 1;
            }
        } else {
            summary.unresolved_pins += table.entries.len();
        }
    }

    let cb_count = cb_legacy.len().max(cb_lp.len());
    summary.unresolved_pins += cb_count.saturating_sub(seen.len());
    if summary.findings.len() > MAX_AUTOPORT_FINDINGS {
        summary.findings.truncate(MAX_AUTOPORT_FINDINGS);
    }
    summary.proved_mismatches = summary.findings.len();
    attach_related_reports(&mut summary.findings);
    summary
}

/// Audit Intel FSP/Alder Lake normalized pads against coreboot macro pins.
pub fn audit_pad_cfg_against_coreboot(
    vendor_pins: &[NormalizedPin],
    coreboot: &CorebootGpioAuditReport,
) -> AutoportAuditSummary {
    let mut summary = AutoportAuditSummary {
        compared_pins: 0,
        proved_matches: 0,
        proved_mismatches: 0,
        unresolved_pins: 0,
        findings: Vec::new(),
    };
    let cb_by_pad: BTreeMap<String, &CorebootMacroPin> = coreboot
        .macro_pins
        .iter()
        .map(|p| (p.pad.trim().to_ascii_uppercase(), p))
        .collect();
    let is_amd = coreboot.format == "amd-pad-cfg";
    if cb_by_pad.is_empty() {
        summary.unresolved_pins = vendor_pins.len();
        return summary;
    }
    for pin in vendor_pins {
        let key = pin.id.trim().to_ascii_uppercase();
        let Some(cb) = cb_by_pad.get(&key).copied() else {
            summary.unresolved_pins += 1;
            continue;
        };
        summary.compared_pins += 1;
        let v_mode = as_str_field(&pin.mode);
        let cb_mode = cb.mode.as_deref();
        let mode_cmp_ok = cb_mode.is_some() && !cb_mode.unwrap_or("").starts_with("MACRO:");
        if mode_cmp_ok {
            let cb_m = cb_mode.unwrap();
            let mode_match = if is_amd && (cb_m == "NATIVE" || cb_m.starts_with("NATIVE:")) {
                v_mode.map(|m| m == "NATIVE" || m.starts_with("NF")).unwrap_or(false)
            } else {
                v_mode.map(|m| m == cb_m).unwrap_or(false)
            };
            if let Some(vm) = v_mode {
                if !mode_match {
                    summary.findings.push(make_finding(
                        &pin.id, pin.pin, "mode", vm, cb_m,
                        format!("Vendor stock configures {} mode={vm}, but coreboot gpio.c sets {cb_m}.", pin.id),
                    ));
                } else {
                    summary.proved_matches += 1;
                }
            }
        }
        let v_dir = as_str_field(&pin.direction);
        let v_dir_norm = v_dir.map(|d| match d {
            "INPUT" | "IN_INV" => "IN",
            "OUTPUT" => "OUT",
            "INOUT_INV" => "INOUT",
            other => other,
        });
        let v_gpio = v_mode == Some("GPIO") || (is_amd && cb_mode == Some("GPIO"));
        let cb_dir = cb.direction.as_deref();
        compare_str_field(&mut summary, &pin.id, pin.pin, "direction", v_dir_norm, cb_dir, None, v_gpio && v_dir_norm.is_some() && cb_dir.is_some());
        let v_out = v_gpio && (v_dir_norm == Some("OUT") || v_dir_norm == Some("INOUT"));
        compare_str_field(&mut summary, &pin.id, pin.pin, "level", as_str_field(&pin.level), cb.level.as_deref(), None, v_out && cb.level.is_some());
        // Reset: skip when vendor pad was FSP PowerConfig=Default (encoded in raw/source limitation)
        let reset_uncertain = pin.raw.contains("reset_default") || pin.raw.contains("Default");
        compare_str_field(&mut summary, &pin.id, pin.pin, "reset", as_str_field(&pin.reset), cb.reset.as_deref(), None, !reset_uncertain && cb.reset.is_some());
        let (v_pull, cb_pull) = match (as_str_field(&pin.pull), cb.pull.as_deref()) {
            (Some(v), Some(c)) => (Some(normalize_vendor_pull(v)), Some(normalize_cb_pull(c))),
            _ => (None, None),
        };
        compare_str_field(&mut summary, &pin.id, pin.pin, "pull", v_pull.as_deref(), cb_pull.as_deref(), None, v_pull.is_some() && cb_pull.is_some());
        let v_inv = match pin.invert { FieldState::Known(b) => Some(b), _ => None };
        compare_bool_field(&mut summary, &pin.id, pin.pin, "invert", v_inv, cb.invert, None, cb.invert.is_some());
        let v_trig = as_str_field(&pin.trigger).filter(|t| *t != "N/A" && *t != "DEFAULT" && *t != "UNKNOWN");
        if cb.trigger.as_deref() != Some("OFF") {
            compare_str_field(&mut summary, &pin.id, pin.pin, "trigger", v_trig, cb.trigger.as_deref(), None, cb.trigger.is_some() && v_trig.is_some());
        }
        let v_intr = as_str_field(&pin.interrupt).filter(|i| *i != "UNKNOWN");
        if cb.interrupt.as_deref() != Some("NONE") {
            compare_str_field(&mut summary, &pin.id, pin.pin, "interrupt", v_intr, cb.interrupt.as_deref(), None, cb.interrupt.is_some() && v_intr.is_some());
        }
    }
    summary.unresolved_pins += cb_by_pad.len().saturating_sub(summary.compared_pins);
    if summary.findings.len() > MAX_AUTOPORT_FINDINGS {
        summary.findings.truncate(MAX_AUTOPORT_FINDINGS);
    }
    summary.proved_mismatches = summary.findings.len();
    attach_related_reports(&mut summary.findings);
    summary
}

/// Deterministic simulator of the AMD SB800 legacy/banked/remote GPIO
/// access pattern recovered by `scan_amd_sb800`.
pub fn simulate_amd_mmio(accesses: &[super::gpio::AmdMmioAccess], helpers: &[super::gpio::AmdHelperCall]) -> (Vec<String>, Vec<String>) {
    let mut writes = Vec::new();
    let mut warnings = Vec::new();
    for h in helpers {
        let Some(addr) = h.ecx_address.as_deref() else { continue };
        let parsed = u32::from_str_radix(addr.trim_start_matches("0x"), 16).ok();
        let Some(addr) = parsed else { continue };
        let rel = addr.wrapping_sub(super::gpio::AMD_ACPI_MMIO_BASE as u32);
        let block = (rel >> 8) & 0xFF;
        let off = rel & 0xFF;
        if !(0..=0x1E).contains(&block) {
            warnings.push(format!("helper {} targets undocumented SB800 block 0x{block:02x}", h.call_ip));
            continue;
        }
        let name = match block {
            0x01 => "gpio",
            0x0D => "iomux",
            0x12 => "remote_gpio",
            0x15 => "gpio0",
            0x16 => "gpio_bank1",
            0x17 => "gpio_bank2",
            0x18 => "gpio_bank3",
            _ => "other",
        };
        writes.push(format!(
            "{} {} @ 0x{addr:08x} ({name}+0x{off:02x}) {} width={:?}",
            h.module, h.call_ip, h.kind, h.edx_width
        ));
    }
    for a in accesses {
        writes.push(format!(
            "{} {} @ {} block={} ({}) offset={} {} width={} value={:?}",
            a.module, a.function, a.address, a.block, a.block_name, a.offset, a.access, a.width, a.value
        ));
    }
    (writes, warnings)
}

#[derive(Debug, Clone, Serialize)]
pub struct CorebootBoardMetadata {
    pub mainboard_dir: Option<String>,
    pub kconfig_part_number: Option<String>,
    pub kconfig_selected: Vec<String>,
    pub board_info: BTreeMap<String, String>,
    pub devicetree_soc: Vec<String>,
    pub devicetree_devices_on: Vec<String>,
    pub devicetree_devices_off: Vec<String>,
    pub hda_verb_codec_ids: Vec<String>,
    pub hda_pin_configs: Vec<String>,
    pub hda_subsystems: Vec<String>,
    pub hda_resets: Vec<String>,
    pub data_vbt_signature: Option<String>,
    pub limitations: Vec<String>,
}

fn extract_calls_with_parens(text: &str, name: &str) -> Vec<String> {
    find_macro_call(text, name)
}

/// Generically parse coreboot board metadata from file names/content pairs,
/// without any board-name tables. The caller supplies `(file_name, text)`.
pub fn parse_coreboot_board_metadata(files: &[(String, String)]) -> CorebootBoardMetadata {
    let mut out = CorebootBoardMetadata {
        mainboard_dir: None,
        kconfig_part_number: None,
        kconfig_selected: Vec::new(),
        board_info: BTreeMap::new(),
        devicetree_soc: Vec::new(),
        devicetree_devices_on: Vec::new(),
        devicetree_devices_off: Vec::new(),
        hda_verb_codec_ids: Vec::new(),
        hda_pin_configs: Vec::new(),
        hda_subsystems: Vec::new(),
        hda_resets: Vec::new(),
        data_vbt_signature: None,
        limitations: Vec::new(),
    };
    for (name, text) in files {
        let base = name.rsplit('/').next().unwrap_or(name);
        match base {
            "Kconfig" => {
                let mut current_config = String::new();
                for line in text.lines() {
                    let l = line.trim();
                    if let Some(rest) = l.strip_prefix("config ") {
                        current_config = rest.trim().to_string();
                    } else if let Some(rest) = l.strip_prefix("default ") {
                        let val = rest.trim();
                        if let Some(quoted) = val.strip_prefix('"') {
                            let s = quoted.trim_end_matches('"').to_string();
                            if current_config == "MAINBOARD_PART_NUMBER"
                                && out.kconfig_part_number.is_none()
                            {
                                out.kconfig_part_number = Some(s);
                            } else if current_config == "MAINBOARD_DIR"
                                && out.mainboard_dir.is_none()
                            {
                                out.mainboard_dir = Some(s);
                            }
                        }
                    } else if let Some(sel) = l.strip_prefix("select ") {
                        out.kconfig_selected.push(sel.trim().to_string());
                    }
                }
            }
            "Kconfig.name" => {
                for line in text.lines() {
                    let l = line.trim();
                    if let Some(idx) = l.find("bool \"") {
                        let rest = &l[idx + 6..];
                        if let Some(end) = rest.find('"') {
                            if out.kconfig_part_number.is_none() {
                                out.kconfig_part_number = Some(rest[..end].to_string());
                            }
                        }
                    }
                }
            }
            "board_info.txt" => {
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim();
                        if !k.is_empty() {
                            out.board_info.insert(k.to_string(), v.trim().to_string());
                        }
                    }
                }
            }
            "devicetree.cb" => {
                for line in text.lines() {
                    let l = line.trim();
                    if let Some(rest) = l.strip_prefix("chip ") {
                        let path = rest.split_whitespace().next().unwrap_or("").trim_matches('"');
                        if !path.is_empty() && !out.devicetree_soc.contains(&path.to_string()) {
                            out.devicetree_soc.push(path.to_string());
                        }
                    } else if let Some(rest) = l.strip_prefix("device ") {
                        let mut parts = rest.split_whitespace();
                        let _kind = parts.next();
                        let dev = parts.next().unwrap_or("");
                        let state = parts.next().unwrap_or("");
                        if !dev.is_empty() && state == "on" {
                            out.devicetree_devices_on.push(dev.to_string());
                        } else if !dev.is_empty() && state == "off" {
                            out.devicetree_devices_off.push(dev.to_string());
                        }
                    }
                }
            }
            "hda_verb.c" => {
                let clean = strip_c_comments(text);
                out.hda_pin_configs.extend(extract_calls_with_parens(&clean, "AZALIA_PIN_CFG"));
                out.hda_subsystems.extend(extract_calls_with_parens(&clean, "AZALIA_SUBVENDOR"));
                out.hda_resets.extend(extract_calls_with_parens(&clean, "AZALIA_RESET"));
                let bytes = text.as_bytes();
                let mut i = 0usize;
                while i + 9 < bytes.len() {
                    if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                        let hex = &text[i + 2..i + 10];
                        if hex.chars().all(|c| c.is_ascii_hexdigit()) {
                            let tok = format!("0x{}", hex.to_ascii_lowercase());
                            if (tok.starts_with("0x10ec")
                                || tok.starts_with("0x8086")
                                || tok.starts_with("0x1022")
                                || tok.starts_with("0x1002")
                                || tok.starts_with("0x14f1")
                                || tok.starts_with("0x13f6"))
                                && !out.hda_verb_codec_ids.contains(&tok)
                            {
                                out.hda_verb_codec_ids.push(tok);
                            }
                        }
                    }
                    i += 1;
                }
            }
            "data.vbt" => {
                let sig: String = text
                    .chars()
                    .take_while(|c| c.is_ascii_graphic() || *c == ' ')
                    .take(20)
                    .collect();
                if !sig.is_empty() {
                    out.data_vbt_signature = Some(sig.trim_end().to_string());
                }
            }
            _ => {}
        }
    }
    if out.mainboard_dir.is_none()
        && out.kconfig_part_number.is_none()
        && out.board_info.is_empty()
        && out.devicetree_soc.is_empty()
    {
        out.limitations.push(
            "No Kconfig, board_info.txt, or devicetree.cb metadata recovered from supplied files."
                .to_string(),
        );
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoportFirmwareSummary {
    pub vbt_count: usize,
    pub vbt_signatures: Vec<String>,
    pub hda_pin_config_count: usize,
    pub hda_subsystem_count: usize,
    pub hda_reset_count: usize,
    pub hda_codec_ids: Vec<String>,
    pub smbios_entry_point_count: usize,
    pub smbios_string_count: usize,
    pub fsp_record_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoportReport {
    pub schema: &'static str,
    pub status: &'static str,
    pub tool_version: &'static str,
    pub platform: String,
    pub reconstructed_pins: Vec<NormalizedPin>,
    pub register_trace: Vec<(String, String)>,
    pub simulator_warnings: Vec<String>,
    pub coreboot_audit: Option<AutoportAuditSummary>,
    pub coreboot_header: Option<String>,
    pub coreboot_board: Option<CorebootBoardMetadata>,
    pub firmware_params: Option<AutoportFirmwareSummary>,
    pub tables_scanned: usize,
    pub limitations: Vec<String>,
}

fn fsp_pad_to_normalized(pad: &FspGpioPad, report: &FspGpioReport) -> NormalizedPin {
    NormalizedPin {
        id: pad.name.clone(),
        pin: None,
        mode: known(pad.mode.clone()),
        direction: known(pad.direction.clone()),
        level: pad
            .output_value
            .map(|v| known(if v != 0 { "HIGH" } else { "LOW" }.to_string()))
            .unwrap_or(FieldState::Unknown),
        invert: known(pad.rx_invert),
        blink: FieldState::Unknown,
        reset: known(pad.reset.clone()),
        interrupt: known(pad.interrupt.clone()),
        trigger: known(pad.trigger.clone()),
        pull: known(pad.termination.clone()),
        sense: FieldState::Unknown,
        raw: format!(
            "{} {} {} reset_default={}",
            pad.pad, pad.config0, pad.config1, pad.reset_default
        ),
        source: format!("fsp:{}", report.platform),
    }
}

fn alderlake_pad_to_normalized(pad: &AlderLakePad, table_index: usize) -> NormalizedPin {
    NormalizedPin {
        id: pad.name.clone(),
        pin: None,
        mode: known(pad.mode.clone()),
        direction: known(pad.direction.clone()),
        level: pad
            .output_value
            .map(|v| known(if v != 0 { "HIGH" } else { "LOW" }.to_string()))
            .unwrap_or(FieldState::Unknown),
        invert: known(pad.rx_invert),
        blink: FieldState::Unknown,
        reset: known(pad.reset.clone()),
        interrupt: known(pad.interrupt.clone()),
        trigger: known(pad.trigger.clone()),
        pull: known(pad.termination.clone()),
        sense: FieldState::Unknown,
        raw: format!("{} {}", pad.dw0, pad.dw1),
        source: format!("alderlake:table{table_index}"),
    }
}

fn amd_pin_to_normalized(
    pin: usize,
    offset: &str,
    accesses: usize,
    writes: usize,
    helper_rmw: usize,
    source: &str,
) -> NormalizedPin {
    NormalizedPin {
        id: format!("GPIO_{pin}"),
        pin: Some(pin),
        mode: FieldState::Unknown,
        direction: FieldState::Unknown,
        level: FieldState::Unknown,
        invert: FieldState::Unknown,
        blink: FieldState::Unknown,
        reset: FieldState::Unknown,
        interrupt: FieldState::Unknown,
        trigger: FieldState::Unknown,
        pull: FieldState::Unknown,
        sense: FieldState::Unknown,
        raw: format!("offset={offset} accesses={accesses} writes={writes} rmw={helper_rmw}"),
        source: source.to_string(),
    }
}


fn amd_pin_from_block_offset(block_name: &str, offset: &str) -> Option<usize> {
    let off = u8::from_str_radix(offset.trim_start_matches("0x"), 16).ok()?;
    match block_name {
        "gpio" => {
            if off <= 0x43 {
                Some(off as usize)
            } else if (0x60..=0x77).contains(&off) {
                Some(128 + (off - 0x60) as usize)
            } else if (0xA0..=0xF4).contains(&off) {
                Some(160 + (off - 0xA0) as usize)
            } else {
                None
            }
        }
        "gpio0" => Some((off as usize) / 4),
        "gpio_bank1" => Some(64 + (off as usize) / 4),
        "gpio_bank2" => Some(128 + (off as usize) / 4),
        "gpio_bank3" => Some(192 + (off as usize) / 4),
        "remote_gpio" => {
            if off < 0xC0 {
                Some(256 + (off as usize) / 4)
            } else {
                Some(256 + (off as usize) - 0xC0)
            }
        }
        _ => None,
    }
}

fn apply_amd_evidence_to_pins(amd: &AmdGpioReport, pins: &mut Vec<NormalizedPin>) {
    let mut by_pin: BTreeMap<usize, usize> = BTreeMap::new();
    for (i, p) in pins.iter().enumerate() {
        if let Some(n) = p.pin {
            by_pin.insert(n, i);
        }
    }
    // AGESA GPIO_CONTROL 3-byte tables: (gpio_pin, pin_function, cfg_byte)
    for table in &amd.agesa_tables {
        if table.kind != "gpio_control_3byte" {
            continue;
        }
        for e in &table.entries {
            let Some(pin_num) = e.get("gpio_pin").and_then(|v| v.as_u64()).map(|v| v as usize) else { continue };
            let func = e.get("pin_function").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
            let cfg_s = e.get("cfg_byte").and_then(|v| v.as_str()).unwrap_or("0x00");
            let cfg = u8::from_str_radix(cfg_s.trim_start_matches("0x"), 16).unwrap_or(0);
            let idx = if let Some(&i) = by_pin.get(&pin_num) {
                i
            } else {
                pins.push(amd_pin_to_normalized(pin_num, "agesa:gpio_control", 0, 1, 0, "amd-sb800:agesa"));
                let i = pins.len() - 1;
                by_pin.insert(pin_num, i);
                i
            };
            let p = &mut pins[idx];
            p.mode = known(if func == 0 { "GPIO" } else { "NATIVE" }.to_string());
            let out_en_b = cfg & (1 << 5) == 0;
            p.direction = known(if out_en_b { "OUT" } else { "IN" }.to_string());
            if out_en_b {
                p.level = known(if cfg & (1 << 6) != 0 { "HIGH" } else { "LOW" }.to_string());
            }
            let pull_up_b = cfg & (1 << 3) == 0;
            let pull_down = cfg & (1 << 4) != 0;
            p.pull = known(if pull_up_b && !pull_down {
                "UP"
            } else if pull_down {
                "DOWN"
            } else {
                "NONE"
            }
            .to_string());
            p.raw = format!("{} agesa_cfg=0x{cfg:02x} func={func}", p.raw);
        }
    }
    // MMIO/helper writes with concrete values: AGESA CFG2 bits.
    for acc in &amd.mmio_accesses {
        let Some(pin_num) = amd_pin_from_block_offset(acc.block_name, acc.offset.as_str()) else { continue };
        let Some(&idx) = by_pin.get(&pin_num) else { continue };
        let Some(v) = acc.value else { continue };
        let p = &mut pins[idx];
        let pu = v & (1 << 20) != 0;
        let pd = v & (1 << 21) != 0;
        p.pull = known(if pu && !pd { "UP" } else if pd && !pu { "DOWN" } else { "NONE" }.to_string());
        let oe = v & (1 << 23) != 0;
        p.direction = known(if oe { "OUT" } else { "IN" }.to_string());
        if oe {
            p.level = known(if v & (1 << 22) != 0 { "HIGH" } else { "LOW" }.to_string());
        }
        p.raw = format!("{} mmio_val=0x{v:08x}", p.raw);
    }
}

fn firmware_summary(data: &[u8]) -> (AutoportFirmwareSummary, Vec<String>) {
    let fw = scan_firmware_params(data);
    let mut sigs = Vec::new();
    for v in &fw.vbt {
        if !sigs.contains(&v.signature) {
            sigs.push(v.signature.clone());
        }
    }
    let mut codecs: Vec<String> = fw.hda_codec_ids.iter().map(|c| format!("0x{:08x}", c.raw)).collect();
    codecs.sort();
    codecs.dedup();
    let summary = AutoportFirmwareSummary {
        vbt_count: fw.vbt.len(),
        vbt_signatures: sigs,
        hda_pin_config_count: fw.hda_pin_configs.len(),
        hda_subsystem_count: fw.hda_subsystems.len(),
        hda_reset_count: fw.hda_resets.len(),
        hda_codec_ids: codecs,
        smbios_entry_point_count: fw.smbios_entry_points.len(),
        smbios_string_count: fw.smbios_strings.len(),
        fsp_record_count: fw.fsp.len(),
    };
    (summary, fw.limitations)
}

/// Build a generic autoport report for a stock ROM and an optional coreboot
/// `gpio.c` source (backward-compatible wrapper without board metadata).
pub fn build_autoport_report(
    data: &[u8],
    platform: &str,
    coreboot_gpio: Option<(&str, &str)>,
) -> AutoportReport {
    build_autoport_report_with_board(data, platform, coreboot_gpio, None)
}

/// Build a generic autoport report including optional coreboot board metadata.
pub fn build_autoport_report_with_board(
    data: &[u8],
    platform: &str,
    coreboot_gpio: Option<(&str, &str)>,
    coreboot_board: Option<CorebootBoardMetadata>,
) -> AutoportReport {
    let scan: FirmwareScan = scan_firmware(data);
    let selected = if platform == "auto" {
        let looks_like_amd = !super::gpio::scan_apcb_blocks(data).is_empty()
            || scan.executable_modules.iter().any(|m| {
                let nl = m.name.to_ascii_lowercase();
                nl.starts_with("amd")
                    || nl.starts_with("fch")
                    || nl.starts_with("promontory")
                    || nl.contains("_amd")
                    || nl.contains("amd_")
                    || nl.contains("_fch")
                    || nl.contains("fch_")
                    || nl.contains("apcb")
            });
        if looks_like_amd {
            "amd-sb800"
        } else {
            let al = scan_alderlake_with_firmware(data, &scan, None);
            if !al.tables.is_empty() {
                "alderlake"
            } else {
                let fsp = scan_fsp_gpio_with_profile_and_firmware(data, &scan, None, None);
                if !fsp.tables.is_empty() {
                    "intel-fsp"
                } else {
                    let pch = scan_intel_pch_with_firmware(data, &scan);
                    if !pch.gpio_tables.is_empty() {
                        "intel-pch"
                    } else {
                        "amd-sb800"
                    }
                }
            }
        }
    } else {
        platform
    };

    let mut limitations = Vec::new();
    let mut reconstructed_pins = Vec::new();
    let mut register_trace = Vec::new();
    let mut simulator_warnings = Vec::new();
    let mut coreboot_header = None;
    let tables_scanned: usize;
    let mut audit = None;
    let cb_report = coreboot_gpio.map(|(path, text)| parse_coreboot_gpio_source(path, text));

    if selected == "intel-pch" {
        let pch = scan_intel_pch_with_firmware(data, &scan);
        tables_scanned = pch.gpio_tables.len();
        limitations.extend(pch.limitations.iter().cloned());
        let multi_table = pch.gpio_tables.len() > 1;
        let mut kind_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for table in &pch.gpio_tables {
            *kind_counts.entry(table.table_kind).or_insert(0) += 1;
        }
        for (idx, table) in pch.gpio_tables.iter().enumerate() {
            let mut pins = intel_pch_entries_to_normalized(table);
            if multi_table {
                let kind = table.table_kind;
                for pin in &mut pins {
                    if kind_counts.get(kind).copied().unwrap_or(0) > 1 {
                        pin.id = format!("{}@{kind}#{idx}", pin.id);
                    } else {
                        pin.id = format!("{}@{kind}", pin.id);
                    }
                }
            }
            reconstructed_pins.extend(pins);
        }
        if let Some(sparse) = pch.gpio_tables.iter().find(|t| t.table_kind == "sparse_override") {
            let snap = LegacyPchRegisterSnapshot::from_sparse_entries(&sparse.entries);
            register_trace.extend(snap.simulate_register_trace());
            limitations.push(
                "Legacy vendor sparse table is an RMW override delta; simulator replays explicit entries at coreboot setup_pch_gpios() order, while real coreboot writes all masked register bits."
                    .to_string(),
            );
        }
        if let Some(full) = pch.gpio_tables.iter().find(|t| t.table_kind == "full_96") {
            let snap = Full96LpRegisterSnapshot::from_entries(&full.entries);
            let (trace, warns) = snap.simulate_register_trace();
            register_trace.extend(trace);
            simulator_warnings.extend(warns);
            let has_sparse = pch.gpio_tables.iter().any(|t| t.table_kind == "sparse_override");
            if has_sparse {
                limitations.push(
                    "Vendor image contains both sparse_override and LP-mode full_96 tables; the full_96 table is applied by the vendor only for LP mobile LPC IDs (0x9c41..0x9c47), so without runtime LPC ID it is marked unresolved in coreboot audits rather than compared as a desktop board map."
                        .to_string(),
                );
            }
            limitations.push(
                "LP-mode full_96 table is applied by vendor only for LP mobile LPC IDs (0x9c41..0x9c47) and uses conf0/conf1 bit layout; it is not merged as legacy register defaults."
                    .to_string(),
            );
        }
        match &cb_report {
            Some(cb) => {
                for p in &cb.legacy_pins {
                    if p.invert == Some(true) && p.pin >= 32 {
                        simulator_warnings.push(format!(
                            "coreboot gpio.c sets GPIO_{} invert, but legacy GPI_INV only covers pins 0..31.",
                            p.pin
                        ));
                    }
                }
                audit = Some(audit_intel_pch_against_coreboot(&pch, cb));
            }
            None => limitations.push(
                "No --coreboot-gpio FILE supplied; coreboot mismatch audit skipped.".to_string(),
            ),
        }
    } else if selected == "amd-sb800" {
        let amd: AmdGpioReport = scan_amd_sb800_with_firmware(data, &scan);
        tables_scanned = amd.apcb_blocks.len() + amd.agesa_tables.len();
        limitations.extend(amd.limitations.iter().cloned());
        for p in &amd.gpio_pins {
            reconstructed_pins.push(amd_pin_to_normalized(p.pin, &p.offset, p.accesses, p.writes, p.helper_rmw, "amd-sb800:gpio"));
        }
        for p in &amd.banked_gpio_pins {
            reconstructed_pins.push(amd_pin_to_normalized(p.pin, &p.offset, p.accesses, p.writes, p.helper_rmw, "amd-sb800:banked_gpio"));
        }
        for p in &amd.remote_gpio_pins {
            reconstructed_pins.push(amd_pin_to_normalized(p.pin, &p.offset, p.accesses, p.writes, p.helper_rmw, "amd-sb800:remote_gpio"));
        }
        apply_amd_evidence_to_pins(&amd, &mut reconstructed_pins);
        let (trace, warnings) = simulate_amd_mmio(&amd.mmio_accesses, &amd.helper_calls);
        register_trace.extend(trace.into_iter().map(|line| ("amd_mmio".to_string(), line)));
        for h in &amd.helper_calls {
            let target = h.ecx_address.clone().unwrap_or_else(|| "?".into());
            register_trace.push((
                format!("AMD_HELPER {} ({})", h.kind, target),
                format!("value={:?} mask={:?}", h.value, h.r8_mask),
            ));
        }
        simulator_warnings.extend(warnings);
        limitations.push(
            "AMD SB800/APCB/AGESA extraction records explicit AGESA GPIO_CONTROL/MMIO evidence; AGESA Function0..3 is decoded as GPIO/NF1..3 and pull/out bits from cfg_byte/CFG2 where explicitly present."
                .to_string(),
        );
        match &cb_report {
            Some(cb) => {
                audit = Some(audit_pad_cfg_against_coreboot(&reconstructed_pins, cb));
            }
            None => limitations.push(
                "No --coreboot-gpio FILE supplied; coreboot mismatch audit skipped.".to_string(),
            ),
        }
    } else if selected == "alderlake" {
        let al = scan_alderlake_with_firmware(data, &scan, None);
        tables_scanned = al.tables.len();
        limitations.extend(al.limitations.iter().cloned());
        coreboot_header = Some(al.coreboot_header.clone());
        for table in &al.tables {
            for pad in &table.pads {
                reconstructed_pins.push(alderlake_pad_to_normalized(pad, table.table_index));
            }
        }
        limitations.push(
            "Alder Lake DW0/DW1 decoding uses signature-anchored heuristic tables; merged output is not a full board map."
                .to_string(),
        );
        match &cb_report {
            Some(cb) => audit = Some(audit_pad_cfg_against_coreboot(&reconstructed_pins, cb)),
            None => limitations.push(
                "No --coreboot-gpio FILE supplied; coreboot mismatch audit skipped.".to_string(),
            ),
        }
    } else {
        let profile = if selected == "intel-fsp" {
            None
        } else if is_fsp_profile(selected) {
            Some(selected)
        } else {
            None
        };
        let fsp = scan_fsp_gpio_with_profile_and_firmware(data, &scan, None, profile);
        tables_scanned = fsp.tables.len();
        limitations.extend(fsp.limitations.iter().cloned());
        coreboot_header = Some(fsp.coreboot_header.clone());
        for pad in &fsp.merged_pads {
            reconstructed_pins.push(fsp_pad_to_normalized(pad, &fsp));
        }
        limitations.push(
            "FSP reconstruction converts 12-byte GPIO_INIT_CONFIG entries to coreboot PAD_CFG macros; audit compares the converted header only when a coreboot source is provided."
                .to_string(),
        );
        match &cb_report {
            Some(cb) => audit = Some(audit_pad_cfg_against_coreboot(&reconstructed_pins, cb)),
            None => limitations.push(
                "No --coreboot-gpio FILE supplied; coreboot mismatch audit skipped.".to_string(),
            ),
        }
    }

    if reconstructed_pins.len() > MAX_AUTOPORT_PINS {
        reconstructed_pins.truncate(MAX_AUTOPORT_PINS);
        limitations.push(format!(
            "Reconstructed pin list truncated to {MAX_AUTOPORT_PINS} entries."
        ));
    }

    let (fw_summary, fw_limitations) = firmware_summary(data);
    if fw_summary.vbt_count == 0
        && fw_summary.hda_pin_config_count == 0
        && fw_summary.smbios_entry_point_count == 0
        && fw_summary.smbios_string_count == 0
        && fw_summary.fsp_record_count == 0
    {
        limitations.push(
            "No VBT, HDA, SMBIOS, or FSP firmware parameter structures were found in the stock image."
                .to_string(),
        );
    } else {
        let _ = fw_limitations;
    }

    if let Some(board) = &coreboot_board {
        limitations.extend(board.limitations.iter().cloned());
    } else {
        limitations.push(
            "No --coreboot-board FILE supplied; coreboot board metadata (Kconfig/devicetree/hda_verb/data.vbt) not parsed."
                .to_string(),
        );
    }

    let status = if reconstructed_pins.is_empty()
        && fw_summary.vbt_count == 0
        && fw_summary.hda_pin_config_count == 0
        && fw_summary.smbios_entry_point_count == 0
        && fw_summary.smbios_string_count == 0
        && fw_summary.fsp_record_count == 0
    {
        "partial"
    } else {
        "ok"
    };

    AutoportReport {
        schema: "rsleigh.uefi-autoport/v1",
        status,
        tool_version: env!("CARGO_PKG_VERSION"),
        platform: selected.to_string(),
        reconstructed_pins,
        register_trace,
        simulator_warnings,
        coreboot_audit: audit,
        coreboot_header,
        coreboot_board,
        firmware_params: Some(fw_summary),
        tables_scanned,
        limitations,
    }
}

/// True when `platform` is a valid `--uefi-autoport --platform` value.
pub fn is_valid_platform(platform: &str) -> bool {
    matches!(platform, "auto" | "intel-pch" | "intel-fsp" | "alderlake" | "amd-sb800")
        || is_fsp_profile(platform)
}

pub fn platform_choices() -> Vec<String> {
    let mut v: Vec<String> = ["auto", "intel-pch", "intel-fsp", "alderlake", "amd-sb800"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    v.extend(fsp_profile_names().iter().map(|s| s.to_string()));
    v
}

#[allow(dead_code)]
fn _anchor(p: &AlderLakePad, f: &FspGpioPad) -> (String, String) {
    (p.name.clone(), f.name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_SOURCE: &str = r#"
        static const struct pch_gpio_set1 pch_gpio_set1_mode = {
            .gpio0 = GPIO_MODE_GPIO,
            .gpio2 = GPIO_MODE_NATIVE,
        };
        static const struct pch_gpio_set1 pch_gpio_set1_direction = {
            .gpio0 = GPIO_DIR_INPUT,
        };
        static const struct pch_gpio_set1 pch_gpio_set1_level = {
            .gpio0 = GPIO_LEVEL_LOW,
        };
        static const struct pch_gpio_set1 pch_gpio_set1_reset = {
            .gpio2 = GPIO_RESET_RSMRST,
        };
        static const struct pch_gpio_set1 pch_gpio_set1_invert = {
            .gpio0 = GPIO_INVERT,
        };
        static const struct pch_gpio_set1 pch_gpio_set1_blink = {};
    "#;

    #[test]
    fn parses_legacy_pch_masks_and_defaults() {
        let r = parse_coreboot_gpio_source("gpio.c", LEGACY_SOURCE);
        assert_eq!(r.status, "ok");
        assert_eq!(r.format, "pch-legacy");
        assert_eq!(r.legacy_pins.len(), 2);
        let p0 = &r.legacy_pins[0];
        assert_eq!(p0.pin, 0);
        assert_eq!(p0.mode.as_deref(), Some("GPIO"));
        assert_eq!(p0.direction.as_deref(), Some("IN"));
        assert_eq!(p0.level.as_deref(), Some("LOW"));
        assert_eq!(p0.invert, Some(true));
        assert_eq!(p0.reset, None);
        let p2 = &r.legacy_pins[1];
        assert_eq!(p2.mode.as_deref(), Some("NATIVE"));
        assert_eq!(p2.reset.as_deref(), Some("RSMRST"));
    }

    #[test]
    fn parses_pad_cfg_macros_for_intel_and_amd() {
        let src = r#"
            static const struct pad_config gpio_table[] = {
                PAD_CFG_NF(GPP_A0, NONE, PLTRST, NF1),
                PAD_CFG_GPO(GPP_B1, 1, PLTRST),
                PAD_CFG_GPI(GPP_C2, UP_20K, DEEP),
                PAD_NC(GPP_A12, NONE),
            };
            static const struct soc_amd_gpio gpio_set[] = {
                PAD_GPO(GPIO_4, HIGH),
                PAD_GPI(GPIO_6, PULL_UP),
                PAD_NF(GPIO_26, PCIE_RST_L, PULL_NONE),
            };
        "#;
        let r = parse_coreboot_gpio_source("gpio.c", src);
        assert_eq!(r.status, "ok");
        assert_eq!(r.macro_pins.len(), 7);
        let nf = r.macro_pins.iter().find(|p| p.pad == "GPP_A0").unwrap();
        assert_eq!(nf.mode.as_deref(), Some("NF1"));
        assert_eq!(nf.reset.as_deref(), Some("PLTRST"));
        let gpo = r.macro_pins.iter().find(|p| p.pad == "GPIO_4").unwrap();
        assert_eq!(gpo.mode.as_deref(), Some("GPIO"));
        assert_eq!(gpo.direction.as_deref(), Some("OUT"));
        assert_eq!(gpo.level.as_deref(), Some("HIGH"));
    }

    #[test]
    fn sparse_entries_are_tri_state_and_audit_flags_mismatch() {
        let table = IntelPchPinTable {
            module: "SBPEI".to_string(),
            table_kind: "sparse_override",
            section: ".data".to_string(),
            section_offset: 0,
            entry_count: 2,
            entries: vec![
                IntelPchPinEntry {
                    pin: 0,
                    config: "0x000b".to_string(),
                    use_sel: Some(true),
                    io_sel: Some(true),
                    level: Some(false),
                    invert: Some(true),
                    blink: Some(false),
                    reset_rsmrst: Some(false),
                },
                IntelPchPinEntry {
                    pin: 2,
                    config: "0x0000".to_string(),
                    use_sel: Some(false),
                    io_sel: Some(false),
                    level: Some(false),
                    invert: Some(false),
                    blink: Some(false),
                    reset_rsmrst: Some(false),
                },
            ],
            override_masks: None,
            notes: vec![],
        };
        let norm = intel_pch_entries_to_normalized(&table);
        assert_eq!(norm.len(), 2);
        assert_eq!(norm[0].mode, FieldState::Known("GPIO".to_string()));
        assert!(norm[0].invert.is_known());

        let cb = parse_coreboot_gpio_source("gpio.c", LEGACY_SOURCE);
        let report = IntelPchGpioReport {
            platform: "intel-pch",
            modules_scanned: 0,
            decoded_instructions: 0,
            pch_modules: vec![],
            gpio_tables: vec![table],
            mmio_addresses: vec![],
            mmio_bases: vec![],
            pci_config_ports: vec![],
            candidate_register_offsets: vec![],
            io_port_immediates: vec![],
            limitations: vec![],
        };
        let audit = audit_intel_pch_against_coreboot(&report, &cb);
        assert!(audit.findings.iter().any(|f| f.pin == Some(2) && f.field == "reset"));
        assert!(audit.proved_matches > 0);
        assert_eq!(audit.proved_mismatches, audit.findings.len());
    }

    #[test]
    fn legacy_register_trace_follows_coreboot_order() {
        let snap = LegacyPchRegisterSnapshot::from_sparse_entries(&[
            IntelPchPinEntry {
                pin: 2,
                config: "0x0000".to_string(),
                use_sel: Some(false),
                io_sel: Some(false),
                level: Some(false),
                invert: Some(false),
                blink: Some(false),
                reset_rsmrst: Some(false),
            },
            IntelPchPinEntry {
                pin: 8,
                config: "0x0020".to_string(),
                use_sel: Some(false),
                io_sel: Some(false),
                level: Some(false),
                invert: Some(false),
                blink: Some(false),
                reset_rsmrst: Some(true),
            },
        ]);
        let trace = snap.simulate_register_trace();
        assert_eq!(
            trace,
            vec![
                ("GP_LVL1 @0x0c".to_string(), "0x00000000".to_string()),
                ("GPIO_USE_SEL1 @0x00".to_string(), "0x00000000".to_string()),
                ("GP_IO_SEL1 @0x04".to_string(), "0x00000000".to_string()),
                ("GP_LVL1 @0x0c".to_string(), "0x00000000".to_string()),
                ("GP_RST_SEL1 @0x60".to_string(), "0x00000100".to_string()),
                ("GPI_INV @0x2c".to_string(), "0x00000000".to_string()),
                ("GPO_BLINK @0x18".to_string(), "0x00000000".to_string()),
            ]
        );
        let snap2 = LegacyPchRegisterSnapshot {
            explicit_mask: [0, 1, 0],
            ..Default::default()
        };
        let trace2 = snap2.simulate_register_trace();
        let names2: Vec<&str> = trace2.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names2,
            vec![
                "GP_LVL2 @0x38",
                "GPIO_USE_SEL2 @0x30",
                "GP_IO_SEL2 @0x34",
                "GP_LVL2 @0x38",
                "GP_RST_SEL2 @0x64",
            ]
        );
    }

    #[test]
    fn parses_lp_map_macros_and_designated_initializers() {
        let src = r#"
            static const struct pch_lp_gpio_map mainboard_lp_gpio_map[] = {
                LP_GPIO_UNUSED,
                LP_GPIO_NATIVE,
                LP_GPIO_ACPI_SCI,
                [3] = { .conf0 = GPIO_MODE_GPIO | GPIO_DIR_OUTPUT | GPO_LEVEL_HIGH, .conf1 = GPIO_SENSE_DISABLE, .owner = GPIO_OWNER_GPIO, .reset = GPIO_RESET_RSMRST },
                LP_GPIO_END,
            };
        "#;
        let r = parse_coreboot_gpio_source("gpio.c", src);
        assert_eq!(r.format, "pch-lp");
        assert_eq!(r.lp_pins.len(), 4);
        assert_eq!(r.lp_pins[0].pin, 0);
        assert_eq!(r.lp_pins[0].mode.as_deref(), Some("GPIO"));
        assert_eq!(r.lp_pins[0].direction.as_deref(), Some("IN"));
        assert_eq!(r.lp_pins[0].sense.as_deref(), Some("DISABLE"));
        assert_eq!(r.lp_pins[1].mode.as_deref(), Some("NATIVE"));
        assert_eq!(r.lp_pins[2].owner.as_deref(), Some("ACPI"));
        assert_eq!(r.lp_pins[2].route.as_deref(), Some("SCI"));
        assert_eq!(r.lp_pins[2].invert, Some(true));
        assert_eq!(r.lp_pins[3].pin, 3);
        assert_eq!(r.lp_pins[3].direction.as_deref(), Some("OUT"));
        assert_eq!(r.lp_pins[3].level.as_deref(), Some("HIGH"));
        assert_eq!(r.lp_pins[3].reset.as_deref(), Some("RSMRST"));
    }

    #[test]
    fn decodes_intel_raw_pad_cfg_struct_and_amd_pad_cfg_struct() {
        let src = r#"
            static const struct pad_config gpio_table[] = {
                _PAD_CFG_STRUCT(GPP_C9, 0x82880100, 0x3000),
                _PAD_CFG_STRUCT(GPP_D9, PAD_FUNC(GPIO) | PAD_RESET(DEEP) | PAD_TRIG(OFF) | PAD_BUF(TX_DISABLE), PAD_PULL(UP_20K)),
                _PAD_CFG_STRUCT_LOCK(GPP_E15, PAD_FUNC(GPIO) | PAD_RESET(PLTRST) | PAD_BUF(TX_DISABLE) | PAD_IRQ_ROUTE(SMI) | PAD_TRIG(LEVEL) | PAD_RX_POL(INVERT), PAD_PULL(NONE), GPIO_LOCK_CONFIG),
            };
            static const struct soc_amd_gpio amd_gpios[] = {
                PAD_CFG_STRUCT(GPIO_12, GPIO_12_IOMUX_GPIOxx, GPIO_OUTPUT_OUT_HIGH),
                PAD_GPO(GPIO_5, LOW),
            };
        "#;
        let r = parse_coreboot_gpio_source("gpio.c", src);
        let raw = r.macro_pins.iter().find(|p| p.pad == "GPP_C9").unwrap();
        assert!(raw.raw_struct);
        assert_eq!(raw.mode.as_deref(), Some("GPIO"));
        assert_eq!(raw.direction.as_deref(), Some("IN"));
        assert_eq!(raw.reset.as_deref(), Some("PLTRST"));
        assert_eq!(raw.pull.as_deref(), Some("UP_20K"));
        let d9 = r.macro_pins.iter().find(|p| p.pad == "GPP_D9").unwrap();
        assert_eq!(d9.direction.as_deref(), Some("IN"));
        assert_eq!(d9.pull.as_deref(), Some("UP_20K"));
        assert_eq!(d9.reset.as_deref(), Some("DEEP"));
        let e15 = r.macro_pins.iter().find(|p| p.pad == "GPP_E15").unwrap();
        assert_eq!(e15.interrupt.as_deref(), Some("SMI"));
        assert_eq!(e15.trigger.as_deref(), Some("LEVEL"));
        assert_eq!(e15.invert, Some(true));
        let g12 = r.macro_pins.iter().find(|p| p.pad == "GPIO_12").unwrap();
        assert_eq!(g12.mode.as_deref(), Some("GPIO"));
        assert_eq!(g12.direction.as_deref(), Some("OUT"));
        assert_eq!(g12.level.as_deref(), Some("HIGH"));
    }

    #[test]
    fn parses_board_metadata_from_coreboot_files() {
        let files = vec![
            ("/tmp/board/Kconfig".to_string(), "config MAINBOARD_DIR\n\tdefault \"asrock/b85m_pro4\"\nconfig MAINBOARD_PART_NUMBER\n\tdefault \"B85M Pro4\"\n\tselect SOUTHBRIDGE_INTEL_LYNXPOINT\n".to_string()),
            ("/tmp/board/board_info.txt".to_string(), "Category: desktop\nROM protocol: SPI\n".to_string()),
            ("/tmp/board/devicetree.cb".to_string(), "chip northbridge/intel/haswell\ndevice pci 00.0 on end\ndevice pci 16.1 off end\nchip southbridge/intel/lynxpoint\n".to_string()),
            ("/tmp/board/hda_verb.c".to_string(), "const u32 cim_verb_data[] = {\n0x10ec0892, AZALIA_PIN_CFG(0, 0x14, 0x01014020), AZALIA_SUBVENDOR(0, 0x1849c892),\n};\n".to_string()),
            ("/tmp/board/data.vbt".to_string(), "$VBT HASWELL    \u{0}rest".to_string()),
        ];
        let m = parse_coreboot_board_metadata(&files);
        assert_eq!(m.mainboard_dir.as_deref(), Some("asrock/b85m_pro4"));
        assert_eq!(m.kconfig_part_number.as_deref(), Some("B85M Pro4"));
        assert!(m.kconfig_selected.contains(&"SOUTHBRIDGE_INTEL_LYNXPOINT".to_string()));
        assert_eq!(m.board_info.get("ROM protocol").map(String::as_str), Some("SPI"));
        assert_eq!(m.devicetree_soc, vec!["northbridge/intel/haswell", "southbridge/intel/lynxpoint"]);
        assert_eq!(m.devicetree_devices_on, vec!["00.0"]);
        assert_eq!(m.devicetree_devices_off, vec!["16.1"]);
        assert_eq!(m.hda_verb_codec_ids, vec!["0x10ec0892"]);
        assert_eq!(m.hda_pin_configs.len(), 1);
        assert_eq!(m.hda_subsystems.len(), 1);
        assert_eq!(m.data_vbt_signature.as_deref(), Some("$VBT HASWELL"));
    }

    #[test]
    fn lp_audit_compares_decoded_fields_and_simulator_uses_coreboot_offsets() {
        let table = IntelPchPinTable {
            module: "SBPEI".to_string(),
            table_kind: "full_96",
            section: ".data".to_string(),
            section_offset: 0,
            entry_count: 2,
            entries: vec![
                IntelPchPinEntry { pin: 0, config: "0x0045".to_string(), use_sel: None, io_sel: None, level: None, invert: None, blink: None, reset_rsmrst: None },
                IntelPchPinEntry { pin: 1, config: "0x0001".to_string(), use_sel: None, io_sel: None, level: None, invert: None, blink: None, reset_rsmrst: None },
            ],
            override_masks: None,
            notes: vec![],
        };
        let cb_src = r#"
            const struct pch_lp_gpio_map mainboard_lp_gpio_map[] = {
                LP_GPIO_UNUSED,
                LP_GPIO_NATIVE,
                LP_GPIO_END
            };
        "#;
        let cb = parse_coreboot_gpio_source("gpio.c", cb_src);
        let report = IntelPchGpioReport {
            platform: "intel-pch",
            modules_scanned: 0,
            decoded_instructions: 0,
            pch_modules: vec![],
            gpio_tables: vec![table.clone()],
            mmio_addresses: vec![],
            mmio_bases: vec![],
            pci_config_ports: vec![],
            candidate_register_offsets: vec![],
            io_port_immediates: vec![],
            limitations: vec![],
        };
        let audit = audit_intel_pch_against_coreboot(&report, &cb);
        // Pin 1: vendor cfg 0x0001 = GPIO OUT LOW vs coreboot LP_GPIO_NATIVE => mode mismatch.
        assert!(audit.findings.iter().any(|f| f.pin == Some(1) && f.field == "mode"));
        let snap = Full96LpRegisterSnapshot::from_entries(&table.entries);
        let (trace, warns) = snap.simulate_register_trace();
        assert!(trace.iter().any(|(n, v)| n == "LP_CONFIG0 pin0 @0x0100" && v == "0x80000001"));
        assert!(warns.iter().any(|w| w.contains("0x1d00")));
        // Synthesized per-pin unmapped-bit warnings must be aggregated.
        let per_pin = warns
            .iter()
            .filter(|w| w.starts_with("full_96 pin "))
            .count();
        assert_eq!(per_pin, 0, "warnings: {warns:?}");
        assert!(warns.iter().any(|w| w.contains("outside the documented LP mapping")));
    }

    #[test]
    fn legacy_audit_gates_fields_when_coreboot_pin_is_native() {
        let table = IntelPchPinTable {
            module: "SBPEI".to_string(),
            table_kind: "sparse_override",
            section: ".data".to_string(),
            section_offset: 0,
            entry_count: 1,
            entries: vec![IntelPchPinEntry {
                pin: 29,
                config: "0x0005".to_string(),
                use_sel: Some(true),
                io_sel: Some(true),
                level: Some(true),
                invert: Some(false),
                blink: Some(false),
                reset_rsmrst: Some(false),
            }],
            override_masks: None,
            notes: vec![],
        };
        let cb_src = r#"
            static const struct pch_gpio_set1 pch_gpio_set1_mode = {
                .gpio29 = GPIO_MODE_NATIVE,
            };
            static const struct pch_gpio_set1 pch_gpio_set1_level = {
                .gpio29 = GPIO_LEVEL_LOW,
            };
        "#;
        let cb = parse_coreboot_gpio_source("gpio.c", cb_src);
        let report = IntelPchGpioReport {
            platform: "intel-pch",
            modules_scanned: 0,
            decoded_instructions: 0,
            pch_modules: vec![],
            gpio_tables: vec![table],
            mmio_addresses: vec![],
            mmio_bases: vec![],
            pci_config_ports: vec![],
            candidate_register_offsets: vec![],
            io_port_immediates: vec![],
            limitations: vec![],
        };
        let audit = audit_intel_pch_against_coreboot(&report, &cb);
        let fields: Vec<&str> = audit.findings.iter().map(|f| f.field.as_str()).collect();
        assert!(fields.contains(&"mode"), "{fields:?}");
        assert!(!fields.contains(&"level"), "{fields:?}");
        assert!(!fields.contains(&"direction"), "{fields:?}");
        assert!(!fields.contains(&"invert"), "{fields:?}");
        assert!(!fields.contains(&"blink"), "{fields:?}");
    }

    #[test]
    fn full_96_not_proved_against_lp_when_dual_table_present() {
        let sparse = IntelPchPinTable {
            module: "SBPEI".to_string(),
            table_kind: "sparse_override",
            section: ".data".to_string(),
            section_offset: 0,
            entry_count: 1,
            entries: vec![IntelPchPinEntry {
                pin: 2,
                config: "0x0000".to_string(),
                use_sel: Some(false),
                io_sel: Some(false),
                level: Some(false),
                invert: Some(false),
                blink: Some(false),
                reset_rsmrst: Some(false),
            }],
            override_masks: None,
            notes: vec![],
        };
        let full = IntelPchPinTable {
            module: "SBPEI".to_string(),
            table_kind: "full_96",
            section: ".data".to_string(),
            section_offset: 0,
            entry_count: 2,
            entries: vec![
                IntelPchPinEntry { pin: 0, config: "0x0045".to_string(), use_sel: None, io_sel: None, level: None, invert: None, blink: None, reset_rsmrst: None },
                IntelPchPinEntry { pin: 1, config: "0x0001".to_string(), use_sel: None, io_sel: None, level: None, invert: None, blink: None, reset_rsmrst: None },
            ],
            override_masks: None,
            notes: vec![],
        };
        let cb_src = r#"
            const struct pch_lp_gpio_map mainboard_lp_gpio_map[] = {
                LP_GPIO_UNUSED,
                LP_GPIO_NATIVE,
                LP_GPIO_END
            };
        "#;
        let cb = parse_coreboot_gpio_source("gpio.c", cb_src);
        let report = IntelPchGpioReport {
            platform: "intel-pch",
            modules_scanned: 0,
            decoded_instructions: 0,
            pch_modules: vec![],
            gpio_tables: vec![sparse, full],
            mmio_addresses: vec![],
            mmio_bases: vec![],
            pci_config_ports: vec![],
            candidate_register_offsets: vec![],
            io_port_immediates: vec![],
            limitations: vec![],
        };
        let audit = audit_intel_pch_against_coreboot(&report, &cb);
        assert_eq!(audit.proved_mismatches, 0, "{audit:?}");
        assert!(audit.unresolved_pins >= 2, "{audit:?}");
    }

    #[test]
    fn amd_simulator_warns_on_undocumented_block_and_traces_known_block() {
        let mk_access = |block_name: &'static str, offset: &str| super::super::gpio::AmdMmioAccess {
            module: "FCH".to_string(),
            function: "GpioInit".to_string(),
            instruction_ip: "0x1000".to_string(),
            address: "0xfed81514".to_string(),
            block: "0x15".to_string(),
            block_name,
            offset: offset.to_string(),
            width: 4,
            access: "write",
            value: Some(0x00d0_0000),
            value_mask: None,
            base_register: None,
            index_register: None,
            displacement: "0x0".to_string(),
            source: "literal",
        };
        let accesses = vec![mk_access("gpio0", "0x14")];
        let helpers = vec![
            super::super::gpio::AmdHelperCall {
                module: "FCH".to_string(),
                function: "GpioInit".to_string(),
                call_ip: "0x2000".to_string(),
                target: "0x3000".to_string(),
                ecx_address: Some("0xfed81514".to_string()),
                edx_width: Some(3),
                r8_mask: Some(0x00d0_0000),
                r9_or: Some(0x00d0_0000),
                value: Some(0x00d0_0000),
                kind: "write",
            },
            super::super::gpio::AmdHelperCall {
                module: "FCH".to_string(),
                function: "GpioInit".to_string(),
                call_ip: "0x2010".to_string(),
                target: "0x3000".to_string(),
                ecx_address: Some("0xfed81600".to_string()),
                edx_width: Some(3),
                r8_mask: None,
                r9_or: None,
                value: Some(0),
                kind: "write",
            },
            super::super::gpio::AmdHelperCall {
                module: "FCH".to_string(),
                function: "GpioInit".to_string(),
                call_ip: "0x2020".to_string(),
                target: "0x3000".to_string(),
                ecx_address: Some("0xfed81f00".to_string()),
                edx_width: Some(3),
                r8_mask: None,
                r9_or: None,
                value: Some(0),
                kind: "write",
            },
        ];
        let (trace, warnings) = simulate_amd_mmio(&accesses, &helpers);
        assert!(trace.iter().any(|t| t.contains("gpio0+0x14")), "{trace:?}");
        assert!(trace.iter().any(|t| t.contains("gpio_bank1")), "{trace:?}");
        assert!(
            trace
                .iter()
                .any(|t| t.contains("value=Some(13631488)") || t.contains("mmio_val=0x00d00000")),
            "{trace:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("undocumented SB800 block 0x1f")),
            "{warnings:?}"
        );
    }

    #[test]
    fn pad_cfg_audit_reports_mode_and_direction_mismatch() {
        let vendor = vec![
            NormalizedPin {
                id: "GPP_A0".to_string(),
                pin: Some(0),
                mode: FieldState::Known("NF1".to_string()),
                direction: FieldState::Known("OUT".to_string()),
                level: FieldState::Known("HIGH".to_string()),
                invert: FieldState::Known(false),
                blink: FieldState::Known(false),
                reset: FieldState::Known("PLTRST".to_string()),
                pull: FieldState::Known("NONE".to_string()),
                sense: FieldState::Known("NONE".to_string()),
                interrupt: FieldState::Known("NONE".to_string()),
                trigger: FieldState::Known("OFF".to_string()),
                source: "stock".to_string(),
                raw: "cfg".to_string(),
            },
            NormalizedPin {
                id: "GPP_B1".to_string(),
                pin: Some(1),
                mode: FieldState::Known("GPIO".to_string()),
                direction: FieldState::Known("IN".to_string()),
                level: FieldState::Unknown,
                invert: FieldState::Known(false),
                blink: FieldState::Known(false),
                reset: FieldState::Known("PLTRST".to_string()),
                pull: FieldState::Known("UP_20K".to_string()),
                sense: FieldState::Known("NONE".to_string()),
                interrupt: FieldState::Known("NONE".to_string()),
                trigger: FieldState::Known("OFF".to_string()),
                source: "stock".to_string(),
                raw: "cfg".to_string(),
            },
        ];
        let cb_src = r#"
            static const struct pad_config gpio_table[] = {
                PAD_CFG_GPO(GPP_A0, 1, PLTRST),
                PAD_CFG_GPO(GPP_B1, 1, PLTRST),
            };
        "#;
        let cb = parse_coreboot_gpio_source("gpio.c", cb_src);
        let audit = audit_pad_cfg_against_coreboot(&vendor, &cb);
        assert_eq!(audit.compared_pins, 2, "{audit:?}");
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.pad == "GPP_A0" && f.field == "mode"),
            "{audit:?}"
        );
        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.pad == "GPP_B1" && f.field == "direction"),
            "{audit:?}"
        );
        assert_eq!(audit.proved_mismatches, audit.findings.len());
    }

    #[test]
    fn build_autoport_report_marks_platform_partial_on_empty_input() {
        let report = build_autoport_report(&[0u8; 256], "intel-pch", None);
        assert_eq!(report.platform, "intel-pch");
        assert_eq!(report.schema, "rsleigh.uefi-autoport/v1");
        assert_eq!(report.status, "partial");
        assert!(report.reconstructed_pins.is_empty());
        assert!(report.coreboot_audit.is_none());
        assert!(!report.limitations.is_empty());
    }
}
