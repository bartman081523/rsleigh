//! Intel FSP `GPIO_INIT_CONFIG` (12-byte) scanner and coreboot pad_config converter.
//!
//! Vendor Intel BIOS images store GPIO configuration as an array of 12-byte
//! `GPIO_INIT_CONFIG` records:
//!
//! ```c
//! typedef struct {
//!     UINT32 Pad;        // encoding << 24 | group << 16 | pin
//!     UINT32 CfgLo;      // GPIO_CONFIG bits [31:0]
//!     UINT32 CfgHi;      // GPIO_CONFIG bits [63:32]
//! } GPIO_INIT_CONFIG;
//! ```
//!
//! Field definitions follow Intel's FSP `GpioConfig.h` headers across all
//! generation packages available in Coreboot:
//!
//! * Skylake (`SkylakeFspBinPkg`): `PadMode:4, HostSoftPadOwn:2, Direction:5,
//!   OutputState:2, InterruptConfig:8, PowerConfig:4, ElectricalConfig:7` in
//!   `CfgLo` and `LockConfig:3, OtherSettings:2, RsvdBits:27` in `CfgHi`.
//! * CoffeeLake/CometLake/IceLake (`CoffeeLakeFspBinPkg`, `CometLakeFspBinPkg`,
//!   `IceLakeFspBinPkg`): `PadMode:5, HostSoftPadOwn:2, Direction:6,
//!   OutputState:2, InterruptConfig:9, PowerConfig:8` in `CfgLo` and
//!   `ElectricalConfig:9, LockConfig:4, OtherSettings:9, RsvdBits:10` in
//!   `CfgHi`. These headers define no 1.8V tolerance enum (bits [8:5] of
//!   ElectricalConfig are reserved).
//! * Kabylake/AmberLake/TigerLake/AlderLake/RaptorLake (`KabylakeFspBinPkg`,
//!   `AmberLakeFspBinPkg`, `TigerLakeFspBinPkg`, `AlderLakeFspBinPkg`,
//!   `RaptorLakeFspBinPkg`): same `CfgLo` layout, `CfgHi` has
//!   `ElectricalConfig:9 (termination[4:0], tolerance[6:5], reserved[8:7]),
//!   LockConfig:4, OtherSettings:2, RsvdBits:17`.
//!
//! Pad encodings follow `GpioSampleDef.h`: legacy `0x02` uses groups
//! `GPP_A..GPP_G, GPD` (0x00..0x07), while modern `0x08` uses the Alder
//! Lake S group ids. Alder Lake and Raptor Lake headers define both
//! encodings; the other packages define only legacy `0x02`.
//!
//! The scanner uses strict documented-enum validation and reserved-bit checks
//! before accepting a record, collects contiguous chains of at least
//! `MIN_CHAIN_ENTRIES` records, deduplicates identical table contents across
//! the raw image and decompressed payloads, and converts the largest chain
//! (the main table) into coreboot `pad_config` macros.
//!
//! Raw `Pad`, `CfgLo`, `CfgHi` and the derived field values are reported
//! alongside the conversion, so every emitted macro can be audited against
//! the bytes in the image.

use super::scan_firmware;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub const FSP_ENTRY_SIZE: usize = 12;
pub const MIN_CHAIN_ENTRIES: usize = 8;

#[derive(Debug, Clone, Copy)]
struct FspGroup {
    id: u8,
    name: &'static str,
    pin_count: u16,
}

/// Legacy `0x02` pad encoding groups (`GPIO_SKL_LP_*` in `GpioSampleDef.h`).
const LEGACY_GROUPS: &[FspGroup] = &[
    FspGroup { id: 0x00, name: "GPP_A", pin_count: 24 },
    FspGroup { id: 0x01, name: "GPP_B", pin_count: 24 },
    FspGroup { id: 0x02, name: "GPP_C", pin_count: 24 },
    FspGroup { id: 0x03, name: "GPP_D", pin_count: 24 },
    FspGroup { id: 0x04, name: "GPP_E", pin_count: 24 },
    FspGroup { id: 0x05, name: "GPP_F", pin_count: 24 },
    FspGroup { id: 0x06, name: "GPP_G", pin_count: 8 },
    FspGroup { id: 0x07, name: "GPD", pin_count: 12 },
];

/// Modern `0x08` pad encoding groups (`GPIO_VER4_S_*` in Alder Lake /
/// Raptor Lake `GpioSampleDef.h`), verified against vendor `7D25` tables.
const MODERN_GROUPS: &[FspGroup] = &[
    FspGroup { id: 0x00, name: "GPP_I", pin_count: 23 },
    FspGroup { id: 0x01, name: "GPP_R", pin_count: 22 },
    FspGroup { id: 0x02, name: "GPP_J", pin_count: 12 },
    FspGroup { id: 0x05, name: "GPP_B", pin_count: 24 },
    FspGroup { id: 0x06, name: "GPP_G", pin_count: 8 },
    FspGroup { id: 0x07, name: "GPP_H", pin_count: 24 },
    FspGroup { id: 0x08, name: "GPD", pin_count: 13 },
    FspGroup { id: 0x0a, name: "GPP_A", pin_count: 15 },
    FspGroup { id: 0x0b, name: "GPP_C", pin_count: 24 },
    FspGroup { id: 0x0d, name: "GPP_S", pin_count: 8 },
    FspGroup { id: 0x0e, name: "GPP_E", pin_count: 22 },
    FspGroup { id: 0x0f, name: "GPP_K", pin_count: 12 },
    FspGroup { id: 0x10, name: "GPP_F", pin_count: 24 },
    FspGroup { id: 0x11, name: "GPP_D", pin_count: 24 },
];

fn groups_for(encoding: u8) -> Option<&'static [FspGroup]> {
    match encoding {
        0x02 => Some(LEGACY_GROUPS),
        0x08 => Some(MODERN_GROUPS),
        _ => None,
    }
}

fn group_by_encoding(encoding: u8, id: u8) -> Option<&'static FspGroup> {
    groups_for(encoding)?.iter().find(|g| g.id == id)
}

fn group_order(name: &str) -> i32 {
    match name {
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
        _ => 99,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FspLayout {
    Skylake,
    CoffeeLake,
    Modern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResetVariant {
    Skylake,
    CoffeeLake,
    Modern,
}

const MODES_NF4: &[u32] = &[1, 3, 5, 7, 9];
const MODES_NF5: &[u32] = &[1, 3, 5, 7, 9, 0x0b];
const MODES_NF6: &[u32] = &[1, 3, 5, 7, 9, 0x0b, 0x0d];

const RESETS_SKL: &[u32] = &[0, 1, 3, 5, 7];
const RESETS_CFL: &[u32] = &[0, 1, 3, 5, 7];
const RESETS_MODERN: &[u32] = &[0, 1, 3, 5, 7, 9, 0x0b, 0x0d, 0x0f];
const GPD_ONLY_SKL: &[u32] = &[7];
// CoffeeLake/CometLake/IceLake document GpioDswReset (7) as GPP not
// applicable, but vendor tables may still encode it; keep it accepted to
// avoid rejecting genuine vendor records.
const GPD_ONLY_CFL: &[u32] = &[];
const GPD_ONLY_MODERN: &[u32] = &[0x0f];

const LOCKS_STD: &[u32] = &[0, 3, 5, 7];
const LOCKS_SKL: &[u32] = &[0, 3, 5];
const LOCKS_CFL: &[u32] = &[0, 1, 3, 5, 0xc, 0xd, 0xf];
const LOCKS_ICL: &[u32] = &[0, 1, 3, 5, 7, 0xc, 0xd, 0xf];

const ENC_LEGACY: &[u8] = &[0x02];
const ENC_BOTH: &[u8] = &[0x02, 0x08];

#[derive(Debug, Clone, Copy)]
pub struct FspProfile {
    pub name: &'static str,
    layout: FspLayout,
    reset_variant: ResetVariant,
    allowed_encodings: &'static [u8],
    allowed_modes: &'static [u32],
    allowed_resets: &'static [u32],
    gpd_only_resets: &'static [u32],
    has_tolerance: bool,
    allowed_locks: &'static [u32],
}

const PROFILE_SKYLAKE: FspProfile = FspProfile {
    name: "skylake-fsp",
    layout: FspLayout::Skylake,
    reset_variant: ResetVariant::Skylake,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_SKL,
    gpd_only_resets: GPD_ONLY_SKL,
    has_tolerance: true,
    allowed_locks: LOCKS_SKL,
};

const PROFILE_KABYLAKE: FspProfile = FspProfile {
    name: "kabylake-fsp",
    layout: FspLayout::Modern,
    reset_variant: ResetVariant::Modern,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_MODERN,
    gpd_only_resets: GPD_ONLY_MODERN,
    has_tolerance: true,
    allowed_locks: LOCKS_STD,
};

const PROFILE_AMBERLAKE: FspProfile = FspProfile {
    name: "amberlake-fsp",
    layout: FspLayout::Modern,
    reset_variant: ResetVariant::Modern,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_MODERN,
    gpd_only_resets: GPD_ONLY_MODERN,
    has_tolerance: true,
    allowed_locks: LOCKS_STD,
};

const PROFILE_COFFEELAKE: FspProfile = FspProfile {
    name: "coffeelake-fsp",
    layout: FspLayout::CoffeeLake,
    reset_variant: ResetVariant::CoffeeLake,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF5,
    allowed_resets: RESETS_CFL,
    gpd_only_resets: GPD_ONLY_CFL,
    has_tolerance: false,
    allowed_locks: LOCKS_CFL,
};

const PROFILE_COMETLAKE: FspProfile = FspProfile {
    name: "cometlake-fsp",
    layout: FspLayout::CoffeeLake,
    reset_variant: ResetVariant::CoffeeLake,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF5,
    allowed_resets: RESETS_CFL,
    gpd_only_resets: GPD_ONLY_CFL,
    has_tolerance: false,
    allowed_locks: LOCKS_CFL,
};

const PROFILE_ICELAKE: FspProfile = FspProfile {
    name: "icelake-fsp",
    layout: FspLayout::CoffeeLake,
    reset_variant: ResetVariant::CoffeeLake,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF6,
    allowed_resets: RESETS_CFL,
    gpd_only_resets: GPD_ONLY_CFL,
    has_tolerance: false,
    allowed_locks: LOCKS_ICL,
};

const PROFILE_TIGERLAKE: FspProfile = FspProfile {
    name: "tigerlake-fsp",
    layout: FspLayout::Modern,
    reset_variant: ResetVariant::Modern,
    allowed_encodings: ENC_LEGACY,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_MODERN,
    gpd_only_resets: GPD_ONLY_MODERN,
    has_tolerance: true,
    allowed_locks: LOCKS_STD,
};

const PROFILE_ALDERLAKE: FspProfile = FspProfile {
    name: "alderlake-fsp",
    layout: FspLayout::Modern,
    reset_variant: ResetVariant::Modern,
    allowed_encodings: ENC_BOTH,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_MODERN,
    gpd_only_resets: GPD_ONLY_MODERN,
    has_tolerance: true,
    allowed_locks: LOCKS_STD,
};

const PROFILE_RAPTORLAKE: FspProfile = FspProfile {
    name: "raptorlake-fsp",
    layout: FspLayout::Modern,
    reset_variant: ResetVariant::Modern,
    allowed_encodings: ENC_BOTH,
    allowed_modes: MODES_NF4,
    allowed_resets: RESETS_MODERN,
    gpd_only_resets: GPD_ONLY_MODERN,
    has_tolerance: true,
    allowed_locks: LOCKS_STD,
};

const FSP_PROFILES: &[FspProfile] = &[
    PROFILE_ALDERLAKE,
    PROFILE_RAPTORLAKE,
    PROFILE_TIGERLAKE,
    PROFILE_KABYLAKE,
    PROFILE_AMBERLAKE,
    PROFILE_ICELAKE,
    PROFILE_COMETLAKE,
    PROFILE_COFFEELAKE,
    PROFILE_SKYLAKE,
];

pub fn fsp_profile_names() -> Vec<&'static str> {
    FSP_PROFILES.iter().map(|p| p.name).collect()
}

pub fn is_fsp_profile(name: &str) -> bool {
    FSP_PROFILES.iter().any(|p| p.name == name)
}

fn profile_by_name(name: &str) -> Option<&'static FspProfile> {
    FSP_PROFILES.iter().find(|p| p.name == name)
}

#[derive(Debug, Clone, Copy)]
struct DecodedFields {
    mode: u32,
    own: u32,
    dir: u32,
    out: u32,
    intr: u32,
    pwr: u32,
    term: u32,
    tol: u32,
    lock: u32,
    other: u32,
}

fn extract_fields(profile: &FspProfile, lo: u32, hi: u32) -> Option<DecodedFields> {
    let (mode, own, dir, out, intr, pwr, elec, lock, other) = match profile.layout {
        FspLayout::Skylake => {
            if hi >> 5 != 0 {
                return None;
            }
            let elec = (lo >> 25) & 0x7f;
            (
                lo & 0xf,
                (lo >> 4) & 3,
                (lo >> 6) & 0x1f,
                (lo >> 11) & 3,
                (lo >> 13) & 0xff,
                (lo >> 21) & 0xf,
                elec,
                hi & 0x7,
                (hi >> 3) & 3,
            )
        }
        FspLayout::CoffeeLake => {
            if hi >> 22 != 0 {
                return None;
            }
            let elec = hi & 0x1ff;
            (
                lo & 0x1f,
                (lo >> 5) & 3,
                (lo >> 7) & 0x3f,
                (lo >> 13) & 3,
                (lo >> 15) & 0x1ff,
                (lo >> 24) & 0xff,
                elec,
                (hi >> 9) & 0xf,
                (hi >> 13) & 0x1ff,
            )
        }
        FspLayout::Modern => {
            if hi >> 15 != 0 {
                return None;
            }
            let elec = hi & 0x1ff;
            (
                lo & 0x1f,
                (lo >> 5) & 3,
                (lo >> 7) & 0x3f,
                (lo >> 13) & 3,
                (lo >> 15) & 0x1ff,
                (lo >> 24) & 0xff,
                elec,
                (hi >> 9) & 0xf,
                (hi >> 13) & 3,
            )
        }
    };
    if !profile.allowed_modes.contains(&mode) {
        return None;
    }
    if !matches!(own, 0 | 1 | 3) {
        return None;
    }
    if !matches!(dir, 0 | 5 | 7 | 9 | 11 | 25 | 27) {
        return None;
    }
    if !matches!(out, 0 | 1 | 3) {
        return None;
    }
    if intr & 0x100 != 0 {
        return None;
    }
    if !matches!(intr & 0x1f, 0 | 1 | 3 | 5 | 9 | 0x11) {
        return None;
    }
    if !matches!((intr >> 5) & 7, 0 | 1 | 3 | 5 | 7) {
        return None;
    }
    if !profile.allowed_resets.contains(&pwr) {
        return None;
    }
    let term = elec & 0x1f;
    if !matches!(term, 0 | 1 | 5 | 9 | 0x13 | 0x15 | 0x17 | 0x19 | 0x1b | 0x1f) {
        return None;
    }
    let tol = (elec >> 5) & 3;
    if profile.has_tolerance {
        if !matches!(tol, 0 | 1 | 3) {
            return None;
        }
        if elec & 0x180 != 0 {
            return None;
        }
    } else {
        // CoffeeLake/CometLake/IceLake headers define only the termination
        // mask 0x1F; tolerance bits and ElectricalConfig[8:5] are reserved.
        if elec & 0x1e0 != 0 {
            return None;
        }
    }
    if !profile.allowed_locks.contains(&lock) {
        return None;
    }
    if !matches!(other, 0 | 1 | 3) {
        return None;
    }
    Some(DecodedFields {
        mode,
        own,
        dir,
        out,
        intr,
        pwr,
        term,
        tol,
        lock,
        other,
    })
}

/// Validate a 12-byte FSP `GPIO_INIT_CONFIG` record against the documented
/// `GpioConfig.h` layout/field ranges and reserved-bit positions for a
/// specific generation profile.
pub fn validate_fsp_entry_for(profile: &FspProfile, pad: u32, lo: u32, hi: u32) -> bool {
    let encoding = (pad >> 24) as u8;
    if !profile.allowed_encodings.contains(&encoding) {
        return false;
    }
    let Some(group) = group_by_encoding(encoding, ((pad >> 16) & 0xff) as u8) else {
        return false;
    };
    if (pad & 0xffff) >= group.pin_count as u32 {
        return false;
    }
    let Some(fields) = extract_fields(profile, lo, hi) else {
        return false;
    };
    if profile.gpd_only_resets.contains(&fields.pwr) && group.name != "GPD" {
        return false;
    }
    true
}

/// Validate a 12-byte FSP `GPIO_INIT_CONFIG` record against the default
/// Alder Lake profile (kept for API compatibility).
pub fn validate_fsp_entry(pad: u32, lo: u32, hi: u32) -> bool {
    validate_fsp_entry_for(&PROFILE_ALDERLAKE, pad, lo, hi)
}

#[derive(Debug, Clone, Serialize)]
pub struct FspGpioPad {
    pub index: usize,
    pub name: String,
    pub group: String,
    pub local_index: usize,
    pub offset: usize,
    /// Raw FSP `GPIO_PAD` value (`Pad` word).
    pub pad: String,
    /// Raw FSP `GPIO_CONFIG` low word (`CfgLo`).
    pub config0: String,
    /// Raw FSP `GPIO_CONFIG` high word (`CfgHi`).
    pub config1: String,
    /// Coreboot `pad_config[0]` equivalent (logical reset encoding).
    pub dw0: String,
    /// Coreboot `pad_config[1]` equivalent.
    pub dw1: String,
    pub mode: String,
    pub own: String,
    pub direction: String,
    pub output_value: Option<u8>,
    pub output_default: bool,
    pub reset: String,
    pub reset_default: bool,
    pub termination: String,
    pub interrupt: String,
    pub trigger: String,
    pub rx_invert: bool,
    pub tolerance: String,
    pub lock: String,
    pub other: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FspGpioTable {
    pub table_index: usize,
    /// `"main"` for the largest table (used for `merged_pads` and
    /// `coreboot_header`), `"secondary"` for other accepted chains.
    pub role: String,
    pub offset: usize,
    pub entry_size: usize,
    pub entry_count: usize,
    pub confidence: f64,
    pub file: String,
    pub source: String,
    pub is_vgpio: bool,
    pub duplicate_count: usize,
    pub unique_pads: usize,
    pub groups: Vec<String>,
    pub pads: Vec<FspGpioPad>,
}

#[derive(Debug, Clone)]
pub struct FspGpioReport {
    pub platform: &'static str,
    pub payloads_scanned: usize,
    pub rejected_candidates: usize,
    pub total_valid_entries: usize,
    pub tables: Vec<FspGpioTable>,
    pub merged_pads: Vec<FspGpioPad>,
    pub coreboot_header: String,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct RawEntry {
    offset: usize,
    pad: u32,
    lo: u32,
    hi: u32,
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn mode_name(mode: u32) -> &'static str {
    match mode {
        1 => "GPIO",
        3 => "NF1",
        5 => "NF2",
        7 => "NF3",
        9 => "NF4",
        0x0b => "NF5",
        0x0d => "NF6",
        _ => "UNKNOWN",
    }
}

fn mode_bits(mode: u32) -> u32 {
    match mode {
        0x0b => 5 << 10,
        0x0d => 6 << 10,
        _ => match mode_name(mode) {
            "GPIO" => 0 << 10,
            "NF1" => 1 << 10,
            "NF2" => 2 << 10,
            "NF3" => 3 << 10,
            "NF4" => 4 << 10,
            _ => 0,
        },
    }
}

fn own_name(own: u32) -> &'static str {
    match own {
        0 => "DEFAULT",
        1 => "ACPI",
        3 => "DRIVER",
        _ => "UNKNOWN",
    }
}

fn direction_name(dir: u32) -> &'static str {
    let inv = dir & 0x10 != 0;
    match dir & 0x7 {
        0 => "DEFAULT",
        1 => {
            if inv {
                "INOUT_INV"
            } else {
                "INOUT"
            }
        }
        3 => {
            if inv {
                "IN_INV"
            } else {
                "IN"
            }
        }
        5 => "OUT",
        7 => "NONE",
        _ => "UNKNOWN",
    }
}

fn trigger_name(trig_code: u32) -> &'static str {
    match trig_code {
        0 => "DEFAULT",
        1 => "LEVEL",
        3 => "EDGE_SINGLE",
        5 => "OFF",
        7 => "EDGE_BOTH",
        _ => "UNKNOWN",
    }
}

fn interrupt_name(src: u32) -> &'static str {
    match src {
        0 => "NONE",
        1 => "DIS",
        3 => "NMI",
        5 => "SMI",
        9 => "SCI",
        0x11 => "APIC",
        _ => "UNKNOWN",
    }
}

/// Map FSP `PowerConfig` to a coreboot logical reset token and flag when the
/// FSP value was `GpioResetDefault (0)` (leave hardware state unmodified).
///
/// Reset maps verified in Coreboot:
/// * Skylake (`skylake/gpio.c`): GPP `rst_map` 00b=RSMRST, 01b=DEEP,
///   10b=PLTRST; GPD `rst_map_com2` 00b=PWROK, 01b=DEEP, 10b=PLTRST,
///   11b=RSMRST.
/// * Cannonlake/CoffeeLake/CometLake/IceLake (`cannonlake/gpio.c`,
///   `cannonlake/gpio_cnp_h.c`): same chipset encodings as Skylake.
/// * Kabylake/AmberLake/TigerLake/AlderLake/RaptorLake: GPP 00b=RSMRST,
///   01b=DEEP, 10b=PLTRST; GPD 00b=PWROK, 01b=DEEP, 10b=PLTRST, 11b=RSMRST.
fn fsp_reset_to_coreboot(
    pwr: u32,
    is_gpd: bool,
    variant: ResetVariant,
) -> (&'static str, bool) {
    match variant {
        ResetVariant::Skylake => match pwr {
            0 => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
            // GpioResetPwrGood: GPP RSMRST (00b) / GPD DSW_PWROK (00b -> PWROK).
            1 => {
                if is_gpd {
                    ("PWROK", false)
                } else {
                    ("RSMRST", false)
                }
            }
            3 => ("DEEP", false),
            5 => ("PLTRST", false),
            // GpioResetResume: GPP reserved (rejected); GPD RSMRST (11b).
            7 => ("RSMRST", false),
            _ => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
        },
        ResetVariant::CoffeeLake => match pwr {
            0 => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
            // GpioResumeReset: GPP 00b / GPD 11b, both logical RSMRST.
            1 => ("RSMRST", false),
            3 => ("DEEP", false),
            5 => ("PLTRST", false),
            // GpioDswReset: GPD 00b (PWROK); GPP not applicable.
            7 => {
                if is_gpd {
                    ("PWROK", false)
                } else {
                    ("RSMRST", false)
                }
            }
            _ => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
        },
        ResetVariant::Modern => match pwr {
            0 => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
            1 => ("RSMRST", false),
            3 | 0x0b => ("DEEP", false),
            5 | 0x0d => ("PLTRST", false),
            // GpioDswReset (GPD only, chipset 00b) and deprecated
            // GpioResetPwrGood (GPP RSMRST / GPD DSW_PWROK, both chipset 00b).
            7 => {
                if is_gpd {
                    ("PWROK", false)
                } else {
                    ("RSMRST", false)
                }
            }
            9 => {
                if is_gpd {
                    ("PWROK", false)
                } else {
                    ("RSMRST", false)
                }
            }
            // GpioResetResume (GPD only; chipset 11b). Validation rejects this
            // value on GPP because it is reserved there.
            0x0f => ("RSMRST", false),
            _ => {
                if is_gpd {
                    ("PWROK", true)
                } else {
                    ("RSMRST", true)
                }
            }
        },
    }
}

fn reset_bits(token: &str) -> u32 {
    match token {
        "PWROK" => 0 << 30,
        "DEEP" => 1 << 30,
        "PLTRST" => 2 << 30,
        "RSMRST" => 3 << 30,
        _ => 0 << 30,
    }
}

fn termination_name(term: u32) -> &'static str {
    // FSP encodes non-default terminations as (coreboot PAD_CFG1_PULL field
    // << 1) | 1: 0x05>>1=2 DN_5K, 0x13>>1=9 UP_1K, 0x15>>1=10 UP_5K,
    // 0x17>>1=11 UP_2K, 0x19>>1=12 UP_20K, 0x1B>>1=13 UP_667, 0x1F>>1=15
    // NATIVE. 0 and 1 both mean no pull.
    match term {
        0 | 1 => "NONE",
        5 => "DN_5K",
        9 => "DN_20K",
        0x13 => "UP_1K",
        0x17 => "UP_2K",
        0x15 => "UP_5K",
        0x19 => "UP_20K",
        0x1b => "UP_667",
        0x1f => "NATIVE",
        _ => "NONE",
    }
}

fn tolerance_name(tol: u32) -> &'static str {
    match tol {
        0 => "DEFAULT",
        1 => "NO_1V8",
        3 => "1V8",
        _ => "DEFAULT",
    }
}

fn lock_name(lock: u32, profile: &FspProfile) -> &'static str {
    if profile.layout == FspLayout::CoffeeLake {
        match lock {
            0 => "DEFAULT",
            1 => "PAD_CONFIG_LOCK",
            3 => "PAD_CONFIG_UNLOCK",
            5 => "PAD_LOCK",
            7 => "TX_LOCK_CFG_UNLOCK",
            0x0c => "OUTPUT_STATE_UNLOCK",
            0x0d => "TX_UNLOCK_CFG_LOCK",
            0x0f => "PAD_UNLOCK",
            _ => "DEFAULT",
        }
    } else {
        match lock {
            0 => "DEFAULT",
            3 => "PAD_CONFIG",
            5 => "OUTPUT_STATE",
            7 => "BOTH",
            _ => "DEFAULT",
        }
    }
}

fn other_name(other: u32) -> &'static str {
    match other {
        0 => "DEFAULT",
        1 => "RXRAW1_DIS",
        3 => "RXRAW1_EN",
        _ => "DEFAULT",
    }
}

fn coreboot_route(interrupt: &str) -> Option<&'static str> {
    match interrupt {
        "NMI" => Some("NMI"),
        "SMI" => Some("SMI"),
        "SCI" => Some("SCI"),
        "APIC" => Some("IOAPIC"),
        _ => None,
    }
}

fn coreboot_trigger_token<'a>(trigger: &'a str, interrupt: &str) -> &'a str {
    match trigger {
        "LEVEL" => "LEVEL",
        "EDGE_SINGLE" => "EDGE_SINGLE",
        "EDGE_BOTH" => "EDGE_BOTH",
        "OFF" => "OFF",
        _ => {
            if coreboot_route(interrupt).is_some() {
                "LEVEL"
            } else {
                "OFF"
            }
        }
    }
}

fn coreboot_trigger_bits(trigger: &str, interrupt: &str) -> u32 {
    match coreboot_trigger_token(trigger, interrupt) {
        "LEVEL" => 0 << 25,
        "EDGE_SINGLE" => 1 << 25,
        "OFF" => 2 << 25,
        "EDGE_BOTH" => 3 << 25,
        _ => 2 << 25,
    }
}

fn lock_token(lock: &str, profile: &FspProfile) -> Option<&'static str> {
    if profile.layout == FspLayout::CoffeeLake {
        match lock {
            "PAD_CONFIG_LOCK" => Some("LOCK_CONFIG"),
            "PAD_LOCK" => Some("LOCK_FULL"),
            "TX_LOCK_CFG_UNLOCK" => Some("LOCK_TX"),
            "TX_UNLOCK_CFG_LOCK" => Some("LOCK_CONFIG"),
            // Unlock-only values cannot be expressed as a coreboot
            // lock_action; they are preserved in the JSON/comment fields and
            // default to GPIO_UNLOCK in the generated struct initializer.
            _ => None,
        }
    } else {
        match lock {
            "PAD_CONFIG" => Some("LOCK_CONFIG"),
            "OUTPUT_STATE" => Some("LOCK_TX"),
            "BOTH" => Some("LOCK_FULL"),
            _ => None,
        }
    }
}

fn decode_entry(raw: RawEntry, index: usize, profile: &FspProfile) -> FspGpioPad {
    let encoding = (raw.pad >> 24) as u8;
    let group = group_by_encoding(encoding, ((raw.pad >> 16) & 0xff) as u8)
        .expect("validated group");
    let pin = (raw.pad & 0xffff) as usize;
    let name = format!("{}{}", group.name, pin);
    let is_gpd = group.name == "GPD";
    let fields = extract_fields(profile, raw.lo, raw.hi).expect("validated fields");

    let mode = mode_name(fields.mode).to_string();
    let own = own_name(fields.own).to_string();
    let direction = direction_name(fields.dir).to_string();
    let rx_invert = fields.dir & 0x10 != 0;
    let output_default = fields.out == 0;
    let output_value = if direction == "OUT" || matches!(direction.as_str(), "INOUT" | "INOUT_INV") {
        Some(if fields.out == 3 { 1 } else { 0 })
    } else {
        None
    };
    let (reset, reset_default) =
        fsp_reset_to_coreboot(fields.pwr, is_gpd, profile.reset_variant);
    let termination = termination_name(fields.term).to_string();
    let interrupt = interrupt_name(fields.intr & 0x1f).to_string();
    let trigger = trigger_name((fields.intr >> 5) & 7).to_string();
    let tolerance = tolerance_name(fields.tol).to_string();
    let lock = lock_name(fields.lock, profile).to_string();
    let other = other_name(fields.other).to_string();

    // Coreboot pad_config[0] / [1] equivalent encoding.
    let mut dw0 = mode_bits(fields.mode) | reset_bits(reset);
    let mut dw1 = if fields.term == 0 || fields.term == 1 {
        0u32
    } else {
        ((fields.term >> 1) & 0xf) << 10
    };
    if mode == "GPIO" {
        match direction.as_str() {
            "OUT" => dw0 |= 1 << 9,                      // RX_DISABLE
            "IN" | "IN_INV" => dw0 |= 1 << 8,            // TX_DISABLE
            "NONE" => dw0 |= (1 << 8) | (1 << 9),        // TX_RX_DISABLE
            _ => {}
        }
        if output_value == Some(1) {
            dw0 |= 1; // TX_STATE
        }
        if rx_invert {
            dw0 |= 1 << 23;
        }
        if let Some(route) = coreboot_route(&interrupt) {
            dw0 |= match route {
                "NMI" => 1 << 17,
                "SMI" => 1 << 18,
                "SCI" => 1 << 19,
                "IOAPIC" => 1 << 20,
                _ => 0,
            };
        }
        dw0 |= coreboot_trigger_bits(&trigger, &interrupt);
        let rx_ios = direction == "NONE" || coreboot_route(&interrupt).is_some();
        if rx_ios {
            dw1 |= 9 << 14; // PAD_CFG1_IOSSTATE_TxDRxE
        }
        if fields.own == 3 {
            dw1 |= 1 << 4; // PAD_CFG_OWN_GPIO_DRIVER
        }
    }
    if fields.tol == 3 {
        dw1 |= 1 << 25; // PAD_CFG1_TOL_1V8
    }
    if other == "RXRAW1_EN" {
        dw0 |= 1 << 28; // PAD_CFG0_RXRAW1_MASK
    }

    FspGpioPad {
        index,
        name,
        group: group.name.to_string(),
        local_index: pin,
        offset: raw.offset,
        pad: format!("0x{:08x}", raw.pad),
        config0: format!("0x{:08x}", raw.lo),
        config1: format!("0x{:08x}", raw.hi),
        dw0: format!("0x{:08x}", dw0),
        dw1: format!("0x{:08x}", dw1),
        mode,
        own,
        direction,
        output_value,
        output_default,
        reset: reset.to_string(),
        reset_default,
        termination,
        interrupt,
        trigger,
        rx_invert,
        tolerance,
        lock,
        other,
    }
}

/// True when the FSP field combination cannot be represented faithfully by a
/// friendly `PAD_CFG_*` macro and needs an explicit `_PAD_CFG_STRUCT*` form.
fn needs_raw_macro(pad: &FspGpioPad, _profile: &FspProfile) -> bool {
    if pad.lock != "DEFAULT" {
        return true;
    }
    if pad.tolerance == "1V8" || pad.other == "RXRAW1_EN" {
        return true;
    }
    if pad.mode != "GPIO" {
        // Native-function macros only carry pull, reset and function. Extra
        // interrupt/invert/tolerance/lock fields are preserved in raw form.
        return pad.rx_invert
            || matches!(pad.interrupt.as_str(), "SCI" | "SMI" | "NMI" | "APIC");
    }
    let routed = matches!(pad.interrupt.as_str(), "SCI" | "SMI" | "NMI" | "APIC");
    let trig = coreboot_trigger_token(&pad.trigger, &pad.interrupt);
    match pad.direction.as_str() {
        "OUT" => pad.rx_invert || routed || trig != "OFF",
        "NONE" => {
            pad.reset != "DEEP"
                || pad.own == "DRIVER"
                || pad.rx_invert
                || routed
                || trig != "OFF"
        }
        "IN" | "IN_INV" => {
            if pad.own == "DRIVER" && matches!(pad.interrupt.as_str(), "SCI" | "SMI" | "NMI") {
                return true;
            }
            if pad.rx_invert && !matches!(pad.interrupt.as_str(), "SCI" | "SMI" | "NMI" | "APIC")
            {
                return true;
            }
            if !routed && trig != "OFF" {
                // PAD_CFG_GPI_TRIG_OWN supports explicit trigger; APIC/SCI/SMI
                // macros also take a trigger argument.
                return false;
            }
            if routed && pad.output_value.is_some() {
                return true;
            }
            false
        }
        // INOUT/INOUT_INV/DEFAULT: no friendly macro preserves every field.
        _ => true,
    }
}

fn raw_macro(pad: &FspGpioPad, profile: &FspProfile) -> String {
    let func = format!("PAD_FUNC({})", pad.mode);
    let mut d0: Vec<String> = vec![func, format!("PAD_RESET({})", pad.reset)];
    if pad.mode == "GPIO" {
        match pad.direction.as_str() {
            "OUT" => {
                d0.push("PAD_BUF(RX_DISABLE)".to_string());
                if pad.output_value == Some(1) {
                    d0.push("PAD_CFG0_TX_STATE".to_string());
                }
            }
            "IN" | "IN_INV" => d0.push("PAD_BUF(TX_DISABLE)".to_string()),
            "NONE" => d0.push("PAD_BUF(TX_RX_DISABLE)".to_string()),
            "INOUT" | "INOUT_INV" => {
                if pad.output_value == Some(1) {
                    d0.push("PAD_CFG0_TX_STATE".to_string());
                }
            }
            _ => {}
        }
        d0.push(format!(
            "PAD_TRIG({})",
            coreboot_trigger_token(&pad.trigger, &pad.interrupt)
        ));
        if let Some(route) = coreboot_route(&pad.interrupt) {
            d0.push(format!("PAD_IRQ_ROUTE({route})"));
        }
        if pad.rx_invert {
            d0.push("PAD_RX_POL(INVERT)".to_string());
        }
    }
    if pad.other == "RXRAW1_EN" {
        d0.push("PAD_CFG0_RXRAW1_MASK".to_string());
    }
    let rx_ios = pad.mode == "GPIO"
        && (pad.direction == "NONE" || coreboot_route(&pad.interrupt).is_some());
    let ios = if rx_ios { "TxDRxE" } else { "TxLASTRxE" };
    let mut d1: Vec<String> = vec![format!("PAD_PULL({})", pad.termination)];
    d1.push(format!("PAD_IOSSTATE({ios})"));
    if pad.tolerance == "1V8" {
        d1.push("PAD_CFG1_TOL_1V8".to_string());
    }
    if pad.mode == "GPIO" && pad.own == "DRIVER" {
        d1.push("PAD_CFG_OWN_GPIO(DRIVER)".to_string());
    }
    let d0s = d0.join(" | ");
    let d1s = d1.join(" | ");
    if let Some(lt) = lock_token(&pad.lock, profile) {
        format!(
            "_PAD_CFG_STRUCT_LOCK({}, {}, {}, PAD_LOCK({}))",
            pad.name, d0s, d1s, lt
        )
    } else {
        format!("_PAD_CFG_STRUCT({}, {}, {})", pad.name, d0s, d1s)
    }
}

fn generate_pad_macro(pad: &FspGpioPad, profile: &FspProfile) -> String {
    if needs_raw_macro(pad, profile) {
        return raw_macro(pad, profile);
    }
    if pad.mode != "GPIO" {
        return format!(
            "PAD_CFG_NF({}, {}, {}, {})",
            pad.name, pad.termination, pad.reset, pad.mode
        );
    }
    let own = if pad.own == "DRIVER" { "DRIVER" } else { "ACPI" };
    let inv = if pad.rx_invert { "INVERT" } else { "NONE" };
    let trig = coreboot_trigger_token(&pad.trigger, &pad.interrupt);
    match pad.direction.as_str() {
        "OUT" => {
            let val = pad.output_value.unwrap_or(0);
            if pad.own == "DRIVER" {
                format!(
                    "PAD_CFG_GPO_GPIO_DRIVER({}, {}, {}, {})",
                    pad.name, val, pad.reset, pad.termination
                )
            } else if pad.termination == "NONE" {
                format!("PAD_CFG_GPO({}, {}, {})", pad.name, val, pad.reset)
            } else {
                format!(
                    "PAD_CFG_TERM_GPO({}, {}, {}, {})",
                    pad.name, val, pad.termination, pad.reset
                )
            }
        }
        "NONE" => format!("PAD_NC({}, {})", pad.name, pad.termination),
        "IN" | "IN_INV" => match pad.interrupt.as_str() {
            "APIC" => {
                if own == "DRIVER" {
                    format!(
                        "PAD_CFG_GPI_APIC_DRIVER({}, {}, {}, {}, {})",
                        pad.name, pad.termination, pad.reset, trig, inv
                    )
                } else {
                    format!(
                        "PAD_CFG_GPI_APIC({}, {}, {}, {}, {})",
                        pad.name, pad.termination, pad.reset, trig, inv
                    )
                }
            }
            "SCI" => format!(
                "PAD_CFG_GPI_SCI({}, {}, {}, {}, {})",
                pad.name, pad.termination, pad.reset, trig, inv
            ),
            "SMI" => format!(
                "PAD_CFG_GPI_SMI({}, {}, {}, {}, {})",
                pad.name, pad.termination, pad.reset, trig, inv
            ),
            "NMI" => format!(
                "PAD_CFG_GPI_NMI({}, {}, {}, {}, {})",
                pad.name, pad.termination, pad.reset, trig, inv
            ),
            _ => format!(
                "PAD_CFG_GPI_TRIG_OWN({}, {}, {}, {}, {})",
                pad.name, pad.termination, pad.reset, trig, own
            ),
        },
        _ => raw_macro(pad, profile),
    }
}

pub fn generate_fsp_coreboot_header_for(
    pads: &[FspGpioPad],
    profile: &FspProfile,
) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("/* SPDX-License-Identifier: GPL-2.0-only */".to_string());
    lines.push(String::new());
    lines.push(format!(
        "/* Generated by rsleigh {} backend from FSP GPIO_INIT_CONFIG tables */",
        profile.name
    ));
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
        let macro_str = generate_pad_macro(pad, profile);
        if pad.lock != "DEFAULT" {
            lines.push(format!("\t/* {} - {}, lock={} */", pad.name, pad.mode, pad.lock));
        } else {
            lines.push(format!("\t/* {} - {} */", pad.name, pad.mode));
        }
        lines.push(format!("\t{macro_str},"));
    }
    lines.push("};".to_string());
    lines.push(String::new());
    lines.join("\n")
}

pub fn generate_fsp_coreboot_header(pads: &[FspGpioPad]) -> String {
    generate_fsp_coreboot_header_for(pads, &PROFILE_ALDERLAKE)
}

#[derive(Debug, Default)]
struct RawScan {
    valid_offsets: Vec<usize>,
    rejected_candidates: usize,
    total_valid_entries: usize,
}

#[derive(Debug, Clone)]
struct RawChain {
    offset: usize,
    source: String,
    file: String,
    is_raw_image: bool,
    entries: Vec<RawEntry>,
    content_hash: u64,
}

fn find_chains(data: &[u8], file: &str, is_raw_image: bool, valid_offsets: &[usize]) -> Vec<RawChain> {
    let set: HashSet<usize> = valid_offsets.iter().copied().collect();
    let mut chains: Vec<RawChain> = Vec::new();
    for &start in valid_offsets {
        if start >= FSP_ENTRY_SIZE && set.contains(&(start - FSP_ENTRY_SIZE)) {
            continue;
        }
        let mut entries = Vec::new();
        let mut x = start;
        while set.contains(&x) {
            let pad = u32::from_le_bytes([data[x], data[x + 1], data[x + 2], data[x + 3]]);
            let lo = u32::from_le_bytes([data[x + 4], data[x + 5], data[x + 6], data[x + 7]]);
            let hi = u32::from_le_bytes([data[x + 8], data[x + 9], data[x + 10], data[x + 11]]);
            entries.push(RawEntry {
                offset: x,
                pad,
                lo,
                hi,
            });
            x += FSP_ENTRY_SIZE;
        }
        if entries.len() >= MIN_CHAIN_ENTRIES {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for e in &entries {
                for b in e
                    .pad
                    .to_le_bytes()
                    .into_iter()
                    .chain(e.lo.to_le_bytes())
                    .chain(e.hi.to_le_bytes())
                {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100_0000_01b3);
                }
            }
            chains.push(RawChain {
                offset: start,
                source: if is_raw_image {
                    "raw_image".to_string()
                } else {
                    "payload".to_string()
                },
                file: file.to_string(),
                is_raw_image,
                entries,
                content_hash: h,
            });
        }
    }
    chains
}

#[derive(Default)]
struct ScanAccum {
    tables: Vec<FspGpioTable>,
    by_hash: HashMap<u64, usize>,
    payloads_scanned: usize,
    rejected_candidates: usize,
    total_valid_entries: usize,
}

/// Add chains from a single blob, dropping overlapping shorter chains within
/// that blob and deduplicating identical table content across all blobs.
fn add_chains(acc: &mut ScanAccum, mut chains: Vec<RawChain>, profile: &FspProfile) {
    chains.sort_by(|a, b| {
        b.entries
            .len()
            .cmp(&a.entries.len())
            .then_with(|| b.is_raw_image.cmp(&a.is_raw_image))
            .then_with(|| a.offset.cmp(&b.offset))
    });
    let mut accepted_ranges: Vec<(usize, usize)> = Vec::new();
    for chain in chains {
        let end = chain.offset + chain.entries.len() * FSP_ENTRY_SIZE;
        if let Some(&idx) = acc.by_hash.get(&chain.content_hash) {
            acc.tables[idx].duplicate_count += 1;
            continue;
        }
        if accepted_ranges
            .iter()
            .any(|&(s, e)| chain.offset < e && end > s)
        {
            continue;
        }
        let pads: Vec<FspGpioPad> = chain
            .entries
            .iter()
            .enumerate()
            .map(|(i, &e)| decode_entry(e, i, profile))
            .collect();
        let unique_pads = pads.iter().map(|p| p.name.as_str()).collect::<HashSet<_>>().len();
        let mut groups: Vec<String> = Vec::new();
        for p in &pads {
            if !groups.contains(&p.group) {
                groups.push(p.group.clone());
            }
        }
        groups.sort_by_key(|g| group_order(g));
        let idx = acc.tables.len();
        acc.by_hash.insert(chain.content_hash, idx);
        accepted_ranges.push((chain.offset, end));
        acc.tables.push(FspGpioTable {
            table_index: idx,
            role: "secondary".to_string(),
            offset: chain.offset,
            entry_size: FSP_ENTRY_SIZE,
            entry_count: pads.len(),
            confidence: 1.0,
            file: chain.file,
            source: chain.source,
            is_vgpio: false,
            duplicate_count: 0,
            unique_pads,
            groups,
            pads,
        });
    }
}

fn sort_pads(pads: &mut [FspGpioPad]) {
    pads.sort_by(|a, b| {
        group_order(&a.group)
            .cmp(&group_order(&b.group))
            .then_with(|| a.local_index.cmp(&b.local_index))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Per-blob syntactic candidate offsets gathered once for all FSP profiles.
///
/// A 12-byte FSP record is syntactically possible only at offsets where
/// bytes `[o+2]..=[o+3]` form a `(group, encoding)` pair documented for at
/// least one profile and the pin word at `[o..o+2]` is below the group's pin
/// count. Precomputing these offsets once lets every FSP profile scan the
/// same blob without re-walking bytes that cannot produce either a valid or a
/// rejected record, while preserving the exact candidate and rejection counts.
struct FspCandidateCache {
    /// `(offset, encoding, group_id, pin)`
    candidates: Vec<(usize, u8, u8, u16)>,
}

impl FspCandidateCache {
    fn build(data: &[u8]) -> Self {
        let mut candidates = Vec::new();
        if data.len() < FSP_ENTRY_SIZE {
            return Self { candidates };
        }
        let limit = data.len() - FSP_ENTRY_SIZE;
        let mut o = 0usize;
        while o <= limit {
            let encoding = data[o + 3];
            if matches!(encoding, 0x02 | 0x08) {
                let group_id = data[o + 2];
                if let Some(group) = group_by_encoding(encoding, group_id) {
                    let pin = u16::from_le_bytes([data[o], data[o + 1]]);
                    if pin < group.pin_count {
                        candidates.push((o, encoding, group_id, pin));
                    }
                }
            }
            o += 1;
        }
        Self { candidates }
    }

    fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }
}

fn scan_blob_offsets_from_candidates(
    data: &[u8],
    profile: &FspProfile,
    candidates: &[(usize, u8, u8, u16)],
) -> RawScan {
    let mut scan = RawScan::default();
    let mut rejected_offsets: Vec<usize> = Vec::new();
    for &(o, encoding, group_id, _pin) in candidates {
        if !profile.allowed_encodings.contains(&encoding) {
            continue;
        }
        if group_by_encoding(encoding, group_id).is_none() {
            continue;
        }
        let pad = u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let lo = u32::from_le_bytes([data[o + 4], data[o + 5], data[o + 6], data[o + 7]]);
        let hi = u32::from_le_bytes([data[o + 8], data[o + 9], data[o + 10], data[o + 11]]);
        if validate_fsp_entry_for(profile, pad, lo, hi) {
            scan.valid_offsets.push(o);
            scan.total_valid_entries += 1;
        } else {
            rejected_offsets.push(o);
        }
    }
    let mut valid_idx = 0usize;
    for pos in rejected_offsets {
        while valid_idx < scan.valid_offsets.len()
            && scan.valid_offsets[valid_idx] + FSP_ENTRY_SIZE <= pos
        {
            valid_idx += 1;
        }
        if valid_idx < scan.valid_offsets.len()
            && scan.valid_offsets[valid_idx] < pos + FSP_ENTRY_SIZE
        {
            continue;
        }
        scan.rejected_candidates += 1;
    }
    scan
}

/// Per-blob syntactic candidate lists prepared once across all FSP profiles.
struct FspImageCache {
    /// Cache for the raw image.
    raw: FspCandidateCache,
    /// Cache for each decompressed payload, parallel to `firmware.payloads`.
    payloads: Vec<FspCandidateCache>,
}

impl FspImageCache {
    fn build(data: &[u8], firmware: &super::FirmwareScan) -> Self {
        let raw = FspCandidateCache::build(data);
        let payloads = firmware
            .payloads
            .iter()
            .map(|p| FspCandidateCache::build(&p.bytes))
            .collect();
        Self { raw, payloads }
    }
}

fn scan_profile_with_firmware_and_cache(
    data: &[u8],
    firmware: &super::FirmwareScan,
    cache: &FspImageCache,
    path_hint: Option<&str>,
    profile: &FspProfile,
) -> FspGpioReport {
    let mut acc = ScanAccum::default();
    let raw_path = path_hint.unwrap_or("<raw_image>").to_string();

    // Scan the raw image first so raw offsets are preferred on duplicates.
    let raw_scan = scan_blob_offsets_from_candidates(data, profile, &cache.raw.candidates);
    acc.rejected_candidates += raw_scan.rejected_candidates;
    acc.total_valid_entries += raw_scan.total_valid_entries;
    let raw_chains = find_chains(data, &raw_path, true, &raw_scan.valid_offsets);
    add_chains(&mut acc, raw_chains, profile);

    // Scan decompressed UEFI payloads (deduplicating identical blobs).
    let mut seen_blobs: HashSet<u64> = HashSet::new();
    for (payload, blob_cache) in firmware.payloads.iter().zip(cache.payloads.iter()) {
        if blob_cache.is_empty() {
            continue;
        }
        let blob_hash = fnv1a64(&payload.bytes);
        if !seen_blobs.insert(blob_hash) {
            continue;
        }
        acc.payloads_scanned += 1;
        let scan = scan_blob_offsets_from_candidates(&payload.bytes, profile, &blob_cache.candidates);
        acc.rejected_candidates += scan.rejected_candidates;
        acc.total_valid_entries += scan.total_valid_entries;
        let chains = find_chains(
            &payload.bytes,
            &payload.logical_path,
            false,
            &scan.valid_offsets,
        );
        add_chains(&mut acc, chains, profile);
    }

    // Deterministic order: main first, then entry count desc, raw image
    // before payloads, offset, file.
    acc.tables.sort_by(|a, b| {
        b.entry_count
            .cmp(&a.entry_count)
            .then_with(|| {
                let ar = a.source == "raw_image";
                let br = b.source == "raw_image";
                br.cmp(&ar)
            })
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.file.cmp(&b.file))
    });
    let mut tables = acc.tables;
    for (idx, t) in tables.iter_mut().enumerate() {
        t.table_index = idx;
        t.role = if idx == 0 { "main" } else { "secondary" }.to_string();
    }

    let mut merged_pads: Vec<FspGpioPad> = tables
        .first()
        .map(|t| t.pads.clone())
        .unwrap_or_default();
    sort_pads(&mut merged_pads);
    for t in &mut tables {
        sort_pads(&mut t.pads);
    }
    let coreboot_header = if merged_pads.is_empty() {
        String::new()
    } else {
        generate_fsp_coreboot_header_for(&merged_pads, profile)
    };

    let mut limitations = Vec::new();
    if tables.is_empty() {
        limitations.push(format!(
            "No valid {}-profile FSP GPIO_INIT_CONFIG table (12-byte records, chain >= {MIN_CHAIN_ENTRIES}) was detected in the raw image or decompressed UEFI payloads.",
            profile.name
        ));
    } else {
        let default_reset = merged_pads.iter().filter(|p| p.reset_default).count();
        if default_reset > 0 {
            limitations.push(format!(
                "{default_reset} main-table pad(s) have FSP PowerConfig=Default (unmodified); generated PAD_RESET token reflects hardware default PadRstCfg=00b under the {} coreboot reset map and may differ from board-specific coreboot overrides.",
                profile.name
            ));
        }
        let default_output = merged_pads
            .iter()
            .filter(|p| p.output_default && p.direction == "OUT")
            .count();
        if default_output > 0 {
            limitations.push(format!(
                "{default_output} main-table output pad(s) have FSP OutputState=Default (unmodified); generated macro uses value 0 (low)."
            ));
        }
        let secondary = tables.len().saturating_sub(1);
        if secondary > 0 {
            limitations.push(format!(
                "Main table has {} pad(s); {secondary} secondary FSP chain(s) with >= {MIN_CHAIN_ENTRIES} valid entries are reported with role=secondary and are not merged into the main table.",
                merged_pads.len()
            ));
        }
    }
    if acc.rejected_candidates > 0 {
        limitations.push(format!(
            "{} candidate 12-byte record(s) matched the {} pad group encoding but failed documented FSP field/reserved-bit validation and were rejected.",
            acc.rejected_candidates, profile.name
        ));
    }

    FspGpioReport {
        platform: profile.name,
        payloads_scanned: acc.payloads_scanned,
        rejected_candidates: acc.rejected_candidates,
        total_valid_entries: acc.total_valid_entries,
        tables,
        merged_pads,
        coreboot_header,
        limitations,
    }
}

fn pad_encoding(pad: &FspGpioPad) -> u8 {
    u32::from_str_radix(pad.pad.trim_start_matches("0x"), 16)
        .map(|v| (v >> 24) as u8)
        .unwrap_or(0)
}

fn report_has_modern_encoding(report: &FspGpioReport) -> bool {
    report.merged_pads.iter().any(|p| pad_encoding(p) == 0x08)
}

fn report_has_explicit_power_byte_effects(report: &FspGpioReport) -> bool {
    // Modern-layout profiles (Kabylake/AmberLake/TigerLake/AlderLake/
    // RaptorLake) share identical bit layouts and enum subsets; they are only
    // distinguishable from each other when the caller selects a profile.
    report
        .merged_pads
        .iter()
        .any(|p| matches!(p.reset.as_str(), "RSMRST" | "PWROK" | "DEEP" | "PLTRST"))
}

fn report_has_icl_exclusive(report: &FspGpioReport) -> bool {
    report.merged_pads.iter().any(|p| {
        p.mode == "NF6"
            || matches!(
                p.lock.as_str(),
                "TX_LOCK_CFG_UNLOCK" | "TX_UNLOCK_CFG_LOCK"
            )
    })
}

fn report_has_cfl_exclusive(report: &FspGpioReport) -> bool {
    report.merged_pads.iter().any(|p| {
        p.mode == "NF5"
            || matches!(
                p.lock.as_str(),
                "PAD_CONFIG_LOCK"
                    | "PAD_CONFIG_UNLOCK"
                    | "PAD_LOCK"
                    | "OUTPUT_STATE_UNLOCK"
                    | "PAD_UNLOCK"
            )
    })
}

/// Scan an image for Intel FSP GPIO tables. `profile_name == None` performs
/// layout/enum-based auto detection across all documented generation
/// profiles; an explicit profile name forces that profile's layout and coreboot
/// reset map.
pub fn scan_fsp_gpio_with_profile_and_firmware(
    data: &[u8],
    firmware: &super::FirmwareScan,
    path_hint: Option<&str>,
    profile_name: Option<&str>,
) -> FspGpioReport {
    let cache = FspImageCache::build(data, firmware);
    if let Some(name) = profile_name {
        if let Some(profile) = profile_by_name(name) {
            return scan_profile_with_firmware_and_cache(
                data, firmware, &cache, path_hint, profile,
            );
        }
    }

    // Auto detection across documented layouts/enums:
    // 1. Modern 0x08 pad encoding is unique to Alder Lake / Raptor Lake (and
    //    shares the same layout and enums); pick alderlake-fsp.
    let alder =
        scan_profile_with_firmware_and_cache(data, firmware, &cache, path_hint, &PROFILE_ALDERLAKE);
    if !alder.tables.is_empty() && report_has_modern_encoding(&alder) {
        return alder;
    }
    // 2. Skylake has a unique packed layout (4-bit PadMode/Pwr, 5-bit Dir,
    //    7-bit ElectricalConfig in CfgLo[31:25]).
    let skylake =
        scan_profile_with_firmware_and_cache(data, firmware, &cache, path_hint, &PROFILE_SKYLAKE);
    if !skylake.tables.is_empty() && alder.tables.is_empty() {
        return skylake;
    }
    if !skylake.tables.is_empty() && !alder.tables.is_empty() {
        // Prefer the report with more validated entries; otherwise the
        // modern layout (ADL-era) is the safer default.
        if skylake.total_valid_entries > alder.total_valid_entries {
            return skylake;
        }
    }
    // 3. Legacy 0x02 pads with the modern layout: distinguish Coffee/Comet/
    //    Ice Lake (NF5/NF6 and CFL-style lock enums) from the Kabylake/
    //    AmberLake/TigerLake subset.
    let icelake =
        scan_profile_with_firmware_and_cache(data, firmware, &cache, path_hint, &PROFILE_ICELAKE);
    if !icelake.tables.is_empty() && report_has_icl_exclusive(&icelake) {
        return icelake;
    }
    let coffeelake = scan_profile_with_firmware_and_cache(
        data,
        firmware,
        &cache,
        path_hint,
        &PROFILE_COFFEELAKE,
    );
    if !coffeelake.tables.is_empty() && report_has_cfl_exclusive(&coffeelake) {
        return coffeelake;
    }
    let kabylake =
        scan_profile_with_firmware_and_cache(data, firmware, &cache, path_hint, &PROFILE_KABYLAKE);
    if !kabylake.tables.is_empty() {
        let mut report = kabylake;
        if alder.tables.is_empty() && report_has_explicit_power_byte_effects(&report) {
            report.limitations.push(
                "Auto-selected kabylake-fsp layout (legacy 0x02 pads); Kabylake, AmberLake, TigerLake and legacy AlderLake/RaptorLake tables share this bitfield/enum subset and require an explicit --platform profile to disambiguate."
                    .to_string(),
            );
        }
        return report;
    }
    // 4. No profile produced a chain; return the default Alder Lake report
    //    so callers get the documented partial result and rejection count.
    alder
}

pub fn scan_fsp_gpio_with_profile(
    data: &[u8],
    path_hint: Option<&str>,
    profile_name: Option<&str>,
) -> FspGpioReport {
    let firmware = scan_firmware(data);
    scan_fsp_gpio_with_profile_and_firmware(data, &firmware, path_hint, profile_name)
}

pub fn scan_fsp_gpio(data: &[u8], path_hint: Option<&str>) -> FspGpioReport {
    scan_fsp_gpio_with_profile(data, path_hint, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_registered_and_validate_basic_fields() {
        for name in [
            "skylake-fsp",
            "kabylake-fsp",
            "amberlake-fsp",
            "coffeelake-fsp",
            "cometlake-fsp",
            "icelake-fsp",
            "tigerlake-fsp",
            "alderlake-fsp",
            "raptorlake-fsp",
        ] {
            assert!(is_fsp_profile(name), "{name}");
        }
        assert!(!is_fsp_profile("bogus-fsp"));
        assert_eq!(fsp_profile_names().len(), 9);
        // Documented V1.H shape from the test fixtures: GPP_A0 NF1 PLTRST NONE.
        assert!(validate_fsp_entry((0x08 << 24) | (0x0a << 16), 0x0500_0483, 0x1));
        // Invalid pad encoding / reserved bits rejected.
        assert!(!validate_fsp_entry((0x09 << 24) | (0x0a << 16), 0x0500_0483, 0x1));
        assert!(!validate_fsp_entry((0x08 << 24) | (0x0a << 16), 0xFFFF_FFFF, 0xFFFF_FFFF));
    }

    #[test]
    fn fsp_coreboot_header_contains_pad_cfg_macros() {
        let pads = vec![
            FspGpioPad {
                index: 0,
                name: "GPP_A0".to_string(),
                group: "GPP_A".to_string(),
                local_index: 0,
                offset: 0,
                pad: "0x080a0000".to_string(),
                config0: "0x05000483".to_string(),
                config1: "0x1".to_string(),
                dw0: "0x80000400".to_string(),
                dw1: "0x0".to_string(),
                mode: "NF1".to_string(),
                own: "ACPI".to_string(),
                direction: "NONE".to_string(),
                output_value: None,
                output_default: false,
                reset: "PLTRST".to_string(),
                reset_default: false,
                termination: "NONE".to_string(),
                interrupt: "NONE".to_string(),
                trigger: "OFF".to_string(),
                rx_invert: false,
                tolerance: "DEFAULT".to_string(),
                lock: "NONE".to_string(),
                other: "DEFAULT".to_string(),
            },
            FspGpioPad {
                index: 1,
                name: "GPD12".to_string(),
                group: "GPD".to_string(),
                local_index: 12,
                offset: 12,
                pad: "0x0808000c".to_string(),
                config0: "0x010062e1".to_string(),
                config1: "0x5".to_string(),
                dw0: "0x80000400".to_string(),
                dw1: "0x0".to_string(),
                mode: "GPIO".to_string(),
                own: "ACPI".to_string(),
                direction: "OUT".to_string(),
                output_value: Some(1),
                output_default: false,
                reset: "RSMRST".to_string(),
                reset_default: false,
                termination: "DN_5K".to_string(),
                interrupt: "NONE".to_string(),
                trigger: "OFF".to_string(),
                rx_invert: false,
                tolerance: "DEFAULT".to_string(),
                lock: "NONE".to_string(),
                other: "DEFAULT".to_string(),
            },
        ];
        let header = generate_fsp_coreboot_header(&pads);
        assert!(header.contains("static const struct pad_config gpio_table[]"), "{header}");
        assert!(header.contains("PAD_CFG_"), "{header}");
        assert!(header.contains("GPP_A0"), "{header}");
        assert!(header.contains("GPD12"), "{header}");
    }
}
