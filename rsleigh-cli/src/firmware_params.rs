//! Generic extraction of firmware configuration parameters:
//! VBT / BIOS Data Block, HDA codec verb tables, SMBIOS/DMI entry points and
//! board part-number strings, and Intel FSP INFO_HEADER blocks.
//!
//! The scanner works on both the raw firmware image and every decompressed
//! UEFI payload/module exposed by [`crate::uefi::scan_firmware`]. All records
//! are literal observations (offsets, raw fields, decoded values); nothing is
//! inferred when a structure fails validation.

use crate::uefi::scan_firmware;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize)]
pub struct BdbBlock {
    pub id: u8,
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VbiosData {
    pub bios_type: u8,
    pub relstage: u8,
    pub chipset: u8,
    pub signon: String,
    pub copyright: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VbtRecord {
    pub source: String,
    pub offset: usize,
    pub signature: String,
    pub version: u16,
    pub header_size: u16,
    pub vbt_size: u16,
    pub checksum: u8,
    pub bdb_offset: u32,
    pub bdb_version: u16,
    pub bdb_header_size: u16,
    pub bdb_size: u16,
    pub block_count: usize,
    pub blocks: Vec<BdbBlock>,
    pub vbios_data: Option<VbiosData>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HdaPinConfig {
    pub source: String,
    pub offset: usize,
    pub codec: u8,
    pub pin: u8,
    pub config: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct HdaSubsystem {
    pub source: String,
    pub offset: usize,
    pub codec: u8,
    pub node: u8,
    pub subsystem_id: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct HdaReset {
    pub source: String,
    pub offset: usize,
    pub codec: u8,
    pub node: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct HdaCodecId {
    pub source: String,
    pub offset: usize,
    pub raw: u32,
    pub vendor_id: u16,
    pub device_id: u16,
    pub order: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmbiosEntryPoint {
    pub source: String,
    pub offset: usize,
    pub anchor: &'static str,
    pub length: u8,
    pub major: u8,
    pub minor: u8,
    pub docrev: Option<u8>,
    pub entry_point_revision: Option<u8>,
    pub checksum_valid: bool,
    pub has_dmi_anchor: bool,
    pub table_max_size: Option<u32>,
    pub table_address: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmbiosString {
    pub source: String,
    pub offset: usize,
    pub encoding: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FspRecord {
    pub source: String,
    pub offset: usize,
    pub blob_offset: Option<usize>,
    pub header_length: u32,
    pub spec_version: u8,
    pub header_revision: u8,
    pub image_revision: u32,
    pub image_id: String,
    pub image_size: u32,
    pub image_base: u32,
    pub image_attribute: u16,
    pub image_attribute_name: &'static str,
    pub component_attribute: u16,
    pub component_type: &'static str,
    pub component_release: bool,
    pub component_official: bool,
    pub cfg_region_offset: Option<u32>,
    pub cfg_region_size: Option<u32>,
    pub temp_ram_init_entry_offset: Option<u32>,
    pub notify_phase_entry_offset: Option<u32>,
    pub fsp_memory_init_entry_offset: Option<u32>,
    pub temp_ram_exit_entry_offset: Option<u32>,
    pub fsp_silicon_init_entry_offset: Option<u32>,
    pub fsp_multi_phase_si_init_entry_offset: Option<u32>,
    pub extended_image_revision: Option<u16>,
    pub fsp_multi_phase_mem_init_entry_offset: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FirmwareParamsReport {
    pub platform: &'static str,
    pub sources_scanned: usize,
    pub raw_bytes_scanned: usize,
    pub vbt: Vec<VbtRecord>,
    pub hda_pin_configs: Vec<HdaPinConfig>,
    pub hda_subsystems: Vec<HdaSubsystem>,
    pub hda_resets: Vec<HdaReset>,
    pub hda_codec_ids: Vec<HdaCodecId>,
    pub smbios_entry_points: Vec<SmbiosEntryPoint>,
    pub smbios_strings: Vec<SmbiosString>,
    pub fsp: Vec<FspRecord>,
    pub limitations: Vec<String>,
}

const MAX_RESULTS: usize = 1024;

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn bdb_block_name(id: u8) -> &'static str {
    match id {
        1 => "general_features",
        2 => "general_definitions",
        3 => "old_toggle_list",
        4 => "mode_support_list",
        5 => "generic_mode_table",
        6 => "ext_mmio_regs",
        7 => "swf_io",
        8 => "swf_mmio",
        9 => "dot_clock_table",
        10 => "mode_removal_table",
        11 => "child_device_table",
        12 => "driver_features",
        13 => "driver_persistence",
        14 => "ext_table_ptrs",
        15 => "dot_clock_override",
        16 => "display_select",
        18 => "driver_rotation",
        19 => "display_remove",
        20 => "oem_custom",
        21 => "efp_list",
        22 => "sdvo_lvds_options",
        23 => "sdvo_panel_dtds",
        24 => "sdvo_lvds_pnp_ids",
        25 => "sdvo_lvds_power_seq",
        26 => "tv_options",
        27 => "edp",
        40 => "lvds_options",
        41 => "lvds_lfp_data_ptrs",
        42 => "lvds_lfp_data",
        43 => "lvds_backlight",
        44 => "lvds_power",
        46 => "block_46",
        50 => "mipi",
        51 => "block_51",
        52 => "block_52",
        56 => "block_56",
        57 => "block_57",
        58 => "block_58",
        252 => "skip_252",
        253 => "skip_253",
        254 => "vbios_data",
        _ => "unknown",
    }
}

fn clean_ascii(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let mut s = String::new();
    for &b in &bytes[..end] {
        if b == b'\r' || b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        }
    }
    s.trim().to_string()
}

fn parse_vbt(source: &str, data: &[u8], off: usize) -> Option<VbtRecord> {
    if off + 48 > data.len() {
        return None;
    }
    let sig_bytes = &data[off..off + 20];
    if !sig_bytes.starts_with(b"$VBT ") || !sig_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let version = read_u16(data, off + 20)?;
    let header_size = read_u16(data, off + 22)?;
    let vbt_size = read_u16(data, off + 24)?;
    let checksum = data[off + 26];
    let bdb_offset = read_u32(data, off + 28)?;
    if !(1..=1000).contains(&version)
        || header_size < 48
        || header_size > 256
        || vbt_size < header_size
        || (off + vbt_size as usize) > data.len()
        || (bdb_offset as usize) < header_size as usize
        || (bdb_offset as usize) + 22 > vbt_size as usize
    {
        return None;
    }
    let bdb_abs = off + bdb_offset as usize;
    if !data
        .get(bdb_abs..bdb_abs + 16)
        .is_some_and(|b| b == b"BIOS_DATA_BLOCK ")
    {
        return None;
    }
    let bdb_version = read_u16(data, bdb_abs + 16)?;
    let bdb_header_size = read_u16(data, bdb_abs + 18)?;
    let bdb_size = read_u16(data, bdb_abs + 20)?;
    if bdb_header_size < 22
        || bdb_header_size > 256
        || bdb_size < bdb_header_size
        || bdb_offset as usize + bdb_size as usize > vbt_size as usize
    {
        return None;
    }
    let vbt_end = off + vbt_size as usize;
    let bdb_end = (bdb_abs + bdb_size as usize + 1).min(vbt_end);
    let mut blocks = Vec::new();
    let mut p = bdb_abs + bdb_header_size as usize;
    while p + 3 <= bdb_end && blocks.len() < 512 {
        let id = data[p];
        let size = read_u16(data, p + 1)? as usize;
        if id == 0 && size == 0 {
            break;
        }
        if size > bdb_end.saturating_sub(p + 3) {
            break;
        }
        blocks.push(BdbBlock {
            id,
            name: bdb_block_name(id),
            offset: p,
            size,
        });
        p += 3 + size;
    }
    let vbios_data = blocks.iter().find(|b| b.id == 254 && b.size >= 233).and_then(|b| {
        let d = &data[b.offset + 3..b.offset + 3 + b.size.min(233)];
        if d.len() < 228 {
            return None;
        }
        let signon = clean_ascii(&d[8..8 + 155]);
        let copyright = clean_ascii(&d[163..163 + 61]);
        if signon.is_empty() && copyright.is_empty() {
            return None;
        }
        Some(VbiosData {
            bios_type: d[0],
            relstage: d[1],
            chipset: d[2],
            signon,
            copyright,
        })
    });
    Some(VbtRecord {
        source: source.to_string(),
        offset: off,
        signature: String::from_utf8_lossy(sig_bytes).trim_end().to_string(),
        version,
        header_size,
        vbt_size,
        checksum,
        bdb_offset,
        bdb_version,
        bdb_header_size,
        bdb_size,
        block_count: blocks.len(),
        blocks,
        vbios_data,
    })
}

fn parse_fsp(source: &str, data: &[u8], off: usize) -> Option<FspRecord> {
    if off + 40 > data.len() {
        return None;
    }
    let header_length = read_u32(data, off + 4)?;
    let spec_version = data[off + 10];
    let header_revision = data[off + 11];
    let image_revision = read_u32(data, off + 12)?;
    let image_id_bytes = &data[off + 16..off + 24];
    let image_size = read_u32(data, off + 24)?;
    let image_base = read_u32(data, off + 28)?;
    let image_attribute = read_u16(data, off + 32)?;
    let component_attribute = read_u16(data, off + 34)?;
    if header_length < 72
        || header_length > 128
        || header_length % 4 != 0
        || (off + header_length as usize) > data.len()
        || spec_version < 20
        || spec_version > 64
        || header_revision == 0
        || header_revision > 16
        || image_revision == 0
        || image_revision == 0xFFFF_FFFF
        || !image_id_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
        || image_size < 0x1000
        || image_size > 32 * 1024 * 1024
        || image_size % 0x1000 != 0
        || image_base < 0x10_0000
        || image_base % 0x1000 != 0
        || !(1..=3).contains(&image_attribute)
        || component_attribute == 0
    {
        return None;
    }
    // `image_attribute` is only a capability bit mask (1 = XIP, 2 = memory
    // mapped graphics, 4 = multi-version, 8 = full memory init). The actual
    // component type lives in component_attribute bits 12..15 as defined by
    // coreboot's FSP_HDR_ATTRIB_FSPT/FSPM/FSPS; bits 0 and 1 are the
    // release/official flags.
    let component_type = match component_attribute >> 12 {
        1 => "FSPT",
        2 => "FSPM",
        3 => "FSPS",
        _ => "UNKNOWN",
    };
    let image_attribute_name = component_type;
    let component_release = (component_attribute & 1) != 0;
    let component_official = (component_attribute & 2) != 0;
    let hlen = header_length as usize;
    let image_id = String::from_utf8_lossy(image_id_bytes)
        .trim_end_matches(' ')
        .trim_end_matches('\0')
        .to_string();
    Some(FspRecord {
        source: source.to_string(),
        offset: off,
        blob_offset: off.checked_sub(0x94),
        header_length,
        spec_version,
        header_revision,
        image_revision,
        image_id,
        image_size,
        image_base,
        image_attribute,
        image_attribute_name,
        component_attribute,
        component_type,
        component_release,
        component_official,
        cfg_region_offset: (hlen >= 44).then(|| read_u32(data, off + 36)).flatten(),
        cfg_region_size: (hlen >= 44).then(|| read_u32(data, off + 40)).flatten(),
        temp_ram_init_entry_offset: (hlen >= 52).then(|| read_u32(data, off + 48)).flatten(),
        notify_phase_entry_offset: (hlen >= 60).then(|| read_u32(data, off + 56)).flatten(),
        fsp_memory_init_entry_offset: (hlen >= 64).then(|| read_u32(data, off + 60)).flatten(),
        temp_ram_exit_entry_offset: (hlen >= 68).then(|| read_u32(data, off + 64)).flatten(),
        fsp_silicon_init_entry_offset: (hlen >= 72).then(|| read_u32(data, off + 68)).flatten(),
        fsp_multi_phase_si_init_entry_offset: (hlen >= 76).then(|| read_u32(data, off + 72)).flatten(),
        extended_image_revision: (hlen >= 80).then(|| read_u16(data, off + 76)).flatten(),
        fsp_multi_phase_mem_init_entry_offset: (hlen >= 88).then(|| read_u32(data, off + 80)).flatten(),
    })
}

fn scan_hda_verbs(source: &str, data: &[u8], report: &mut FirmwareParamsReport) {
    // Collect all candidate 4-word verb groups first, then keep only groups
    // that belong to a contiguous HDA verb table (subsystem + reset + multiple
    // pin-config groups). Random 0x7ff constants and isolated pseudo groups in
    // compressed/decoded firmware blobs are discarded.
    #[derive(Clone, Copy)]
    struct Group {
        kind: u8, // 0 = pin, 1 = subsys, 2 = reset
        offset: usize,
        codec: u8,
        node: u8,
        value: u32,
    }
    let mut groups: Vec<Group> = Vec::new();
    let limit = data.len().saturating_sub(15);
    let mut p = 0usize;
    while p < limit {
        // Fast prefilter on byte 1 (verb id high byte):
        //   PIN_CFG   0x71c..0x71f -> byte1 = 0x1c..0x1f
        //   SUBVENDOR 0x720..0x723 -> byte1 = 0x20..0x23
        //   RESET     0x7ff,val=0  -> byte0 = 0, byte1 = 0xff
        // All four words share the 12-bit codec/node field in bytes 2..3.
        let b1 = data[p + 1];
        let (kind, is_group) = if b1 == 0x1C {
            (
                0u8,
                data[p + 5] == 0x1D
                    && data[p + 9] == 0x1E
                    && data[p + 13] == 0x1F
                    && data[p + 6] == data[p + 2]
                    && data[p + 10] == data[p + 2]
                    && data[p + 14] == data[p + 2]
                    && data[p + 7] == data[p + 3]
                    && data[p + 11] == data[p + 3]
                    && data[p + 15] == data[p + 3],
            )
        } else if b1 == 0x20 {
            (
                1u8,
                data[p + 5] == 0x21
                    && data[p + 9] == 0x22
                    && data[p + 13] == 0x23
                    && data[p + 6] == data[p + 2]
                    && data[p + 10] == data[p + 2]
                    && data[p + 14] == data[p + 2]
                    && data[p + 7] == data[p + 3]
                    && data[p + 11] == data[p + 3]
                    && data[p + 15] == data[p + 3],
            )
        } else if b1 == 0xFF {
            (
                2u8,
                data[p] == 0
                    && data[p + 4] == 0
                    && data[p + 8] == 0
                    && data[p + 12] == 0
                    && data[p + 2] == data[p + 2]
                    && data[p + 6] == data[p + 2]
                    && data[p + 10] == data[p + 2]
                    && data[p + 14] == data[p + 2]
                    && data[p + 3] == data[p + 3]
                    && data[p + 7] == data[p + 3]
                    && data[p + 11] == data[p + 3]
                    && data[p + 15] == data[p + 3],
            )
        } else {
            (0xFFu8, false)
        };
        if !is_group {
            p += 4;
            continue;
        }
        let w0 = read_u32(data, p).unwrap();
        let w1 = read_u32(data, p + 4).unwrap();
        let w2 = read_u32(data, p + 8).unwrap();
        let w3 = read_u32(data, p + 12).unwrap();
        let codec = (w0 >> 28) as u8;
        let node = ((w0 >> 20) & 0xFF) as u8;
        let value = match kind {
            0 | 1 => (w0 & 0xFF)
                | ((w1 & 0xFF) << 8)
                | ((w2 & 0xFF) << 16)
                | ((w3 & 0xFF) << 24),
            _ => 0,
        };
        groups.push(Group {
            kind,
            offset: p,
            codec,
            node,
            value,
        });
        p += 16;
    }
    if groups.is_empty() {
        return;
    }
    groups.sort_by_key(|g| g.offset);

    // Partition into clusters separated by > 64 bytes. A real HDA verb table
    // contains a subsystem group, a reset group (or at least several pin
    // groups) and at least 3 pin groups. This rejects isolated 0x7ff words
    // and random 16-byte patterns inside compressed payloads.
    let mut clusters: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for i in 1..groups.len() {
        if groups[i].offset.saturating_sub(groups[i - 1].offset) > 64 {
            clusters.push((start, i));
            start = i;
        }
    }
    clusters.push((start, groups.len()));

    let mut kept: Vec<Group> = Vec::new();
    for (s, e) in clusters {
        let cl = &groups[s..e];
        let pins = cl.iter().filter(|g| g.kind == 0).count();
        let subsys = cl.iter().filter(|g| g.kind == 1).count();
        let resets = cl.iter().filter(|g| g.kind == 2).count();
        if pins >= 3 && (subsys >= 1 || resets >= 1) {
            kept.extend_from_slice(cl);
        }
    }
    if kept.is_empty() {
        return;
    }

    // Emit the real groups. Preserve a deterministic order.
    for g in &kept {
        match g.kind {
            0 => {
                if report.hda_pin_configs.len() < MAX_RESULTS {
                    report.hda_pin_configs.push(HdaPinConfig {
                        source: source.to_string(),
                        offset: g.offset,
                        codec: g.codec,
                        pin: g.node,
                        config: g.value,
                    });
                }
            }
            1 => {
                if report.hda_subsystems.len() < MAX_RESULTS {
                    report.hda_subsystems.push(HdaSubsystem {
                        source: source.to_string(),
                        offset: g.offset,
                        codec: g.codec,
                        node: g.node,
                        subsystem_id: g.value,
                    });
                }
            }
            _ => {
                if report.hda_resets.len() < MAX_RESULTS {
                    report.hda_resets.push(HdaReset {
                        source: source.to_string(),
                        offset: g.offset,
                        codec: g.codec,
                        node: g.node,
                    });
                }
            }
        }
    }

    // Codec vendor/device identifiers only within +/-64 bytes of a kept HDA
    // table entry, so unrelated device IDs in other modules are not reported.
    // A candidate directly adjacent to a 0xffffffff word is a sentinel/list
    // terminator follower rather than a codec ID (real entries pair with a
    // subsystem ID), so it is rejected.
    const VENDORS: &[u16] = &[
        0x10EC, 0x8086, 0x14F1, 0x8384, 0x11D4, 0x1013, 0x434D, 0x1106, 0x1102, 0x1002,
        0x10DE, 0x17CB, 0x13F6, 0x1AF4, 0x1022, 0x106B, 0x103C,
    ];
    let mut seen_codec: HashSet<usize> = HashSet::new();
    for g in &kept {
        let start = g.offset.saturating_sub(64) & !3;
        let end = (g.offset + 64).min(data.len()) & !3;
        let mut q = start;
        while q + 4 <= end {
            if seen_codec.insert(q) {
                let raw = read_u32(data, q).unwrap();
                if raw != 0 && raw != 0xFFFF_FFFF {
                    let prev_is_term = q >= 4 && read_u32(data, q - 4) == Some(0xFFFF_FFFF);
                    let next_is_term = q + 8 <= data.len()
                        && read_u32(data, q + 4) == Some(0xFFFF_FFFF);
                    if prev_is_term || next_is_term {
                        q += 4;
                        continue;
                    }
                    let lo = (raw & 0xFFFF) as u16;
                    let hi = ((raw >> 16) & 0xFFFF) as u16;
                    if VENDORS.contains(&lo) && hi != 0 && hi != 0xFFFF {
                        if report.hda_codec_ids.len() < MAX_RESULTS {
                            report.hda_codec_ids.push(HdaCodecId {
                                source: source.to_string(),
                                offset: q,
                                raw,
                                vendor_id: lo,
                                device_id: hi,
                                order: "vendor_low",
                            });
                        }
                    } else if VENDORS.contains(&hi) && lo != 0 && lo != 0xFFFF {
                        if report.hda_codec_ids.len() < MAX_RESULTS {
                            report.hda_codec_ids.push(HdaCodecId {
                                source: source.to_string(),
                                offset: q,
                                raw,
                                vendor_id: hi,
                                device_id: lo,
                                order: "vendor_high",
                            });
                        }
                    }
                }
            }
            q += 4;
        }
    }
}

fn check_checksum8(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

fn parse_smbios_entry_point(
    source: &str,
    data: &[u8],
    off: usize,
    sm3: bool,
) -> Option<SmbiosEntryPoint> {
    if sm3 {
        if off + 24 > data.len() || &data[off..off + 5] != b"_SM3_" {
            return None;
        }
        let length = data[off + 6];
        let major = data[off + 7];
        let minor = data[off + 8];
        if length != 0x18 || !(2..=3).contains(&major) || minor > 0x20 {
            return None;
        }
        let checksum_valid = check_checksum8(&data[off..off + 24]);
        let table_max_size = read_u32(data, off + 12);
        let table_address = read_u64(data, off + 16);
        // Accept module templates whose checksum/address are still zeroed;
        // the validity flags stay false so consumers can tell them apart.
        Some(SmbiosEntryPoint {
            source: source.to_string(),
            offset: off,
            anchor: "_SM3_",
            length,
            major,
            minor,
            docrev: Some(data[off + 9]),
            entry_point_revision: Some(data[off + 10]),
            checksum_valid,
            has_dmi_anchor: false,
            table_max_size,
            table_address,
        })
    } else {
        if off + 31 > data.len() || &data[off..off + 4] != b"_SM_" {
            return None;
        }
        let length = data[off + 5];
        let major = data[off + 6];
        let minor = data[off + 7];
        if length != 0x1F || !(2..=3).contains(&major) || minor > 0x20 {
            return None;
        }
        let dmi_at = data
            .get(off + 0x10..off + 0x15)
            .is_some_and(|b| b == b"_DMI_");
        let checksum_valid = check_checksum8(&data[off..off + 31]);
        if !dmi_at && !checksum_valid {
            return None;
        }
        Some(SmbiosEntryPoint {
            source: source.to_string(),
            offset: off,
            anchor: "_SM_",
            length,
            major,
            minor,
            docrev: None,
            entry_point_revision: None,
            checksum_valid,
            has_dmi_anchor: dmi_at,
            table_max_size: None,
            table_address: None,
        })
    }
}

fn is_board_string_token(s: &str) -> bool {
    let t = s.trim_matches(|c: char| c == '\0' || c == ' ' || c == '\t' || c == '\r' || c == '\n');
    if t.len() < 4 || t.len() > 96 || !t.is_ascii() {
        return false;
    }
    if !t.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return false;
    }
    // Reject documentation/INF lines and generic sentence text.
    if t.contains("  ") || t.contains(".ndi") || t.contains("DeviceDesc") || t.contains("aliases") {
        return false;
    }
    let bytes = t.as_bytes();
    let mut board_like = false;
    // Board part-number convention: exact token "MS-<alnum>" (e.g. MS-7D25),
    // not "MS-DOS", "SMS-", "MS-ty", or semicolon comments.
    for i in 0..bytes.len() {
        if bytes[i] == b'M' && i + 3 < bytes.len() && bytes[i + 1] == b'S' && bytes[i + 2] == b'-' {
            let mut digits = 0usize;
            let mut j = i + 3;
            while j < bytes.len()
                && (bytes[j].is_ascii_uppercase() || bytes[j].is_ascii_digit() || bytes[j] == b'-')
            {
                if bytes[j].is_ascii_digit() {
                    digits += 1;
                }
                j += 1;
            }
            if digits >= 2 && j - i >= 5 && !t.contains("MS-DOS") {
                board_like = true;
            }
        }
    }
    // Mainboard model strings.
    if t.contains("(MS-") || t.contains("Z690") || t.contains("Z790") || t.contains("B660") || t.contains("H610") {
        board_like = true;
    }
    // Reject generic tokens where MS- prefix is only incidental.
    if t.starts_with("SMS-") || t.ends_with(".ROM") || t.ends_with(".ROM") {
        return false;
    }
    if board_like {
        return true;
    }
    false
}

fn try_ascii_candidate(data: &[u8], start: usize, end: usize, source: &str, report: &mut FirmwareParamsReport, seen: &mut HashSet<String>) {
    if report.smbios_strings.len() >= MAX_RESULTS || end <= start {
        return;
    }
    let bytes = &data[start..end];
    let Ok(s) = std::str::from_utf8(bytes) else {
        return;
    };
    for part in s.split(|c| c == '\0') {
        let p = part.trim();
        if is_board_string_token(p) && seen.insert(p.to_string()) {
            report.smbios_strings.push(SmbiosString {
                source: source.to_string(),
                offset: start,
                encoding: "ascii",
                value: p.to_string(),
            });
        }
    }
}

fn scan_smbios_strings(source: &str, data: &[u8], report: &mut FirmwareParamsReport, seen: &mut HashSet<String>) {
    if report.smbios_strings.len() >= MAX_RESULTS {
        return;
    }
    let n = data.len();
    // ASCII board/model strings: expand around '-' inside printable runs and
    // split on NUL boundaries so trailing/leading garbage is not included.
    let mut i = 0usize;
    while i < n && report.smbios_strings.len() < MAX_RESULTS {
        if data[i] == b'-' {
            let mut start = i;
            while start > 0
                && (0x20..=0x7e).contains(&data[start - 1])
                && i - start < 128
            {
                start -= 1;
            }
            let mut end = i + 1;
            while end < n && (0x20..=0x7e).contains(&data[end]) && end - start < 128 {
                end += 1;
            }
            if end - start >= 4 {
                try_ascii_candidate(data, start, end, source, report, seen);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    // UTF-16LE board/model strings.
    let mut i = 0usize;
    while i + 2 <= n && report.smbios_strings.len() < MAX_RESULTS {
        if data[i] == b'-' && data[i + 1] == 0 {
            let mut start = i;
            while start >= 2
                && (0x20..=0x7e).contains(&data[start - 2])
                && data[start - 1] == 0
                && (i - start) / 2 < 128
            {
                start -= 2;
            }
            let mut end = i + 2;
            while end + 2 <= n
                && (0x20..=0x7e).contains(&data[end])
                && data[end + 1] == 0
                && (end - start) / 2 < 128
            {
                end += 2;
            }
            if (end - start) / 2 >= 4 {
                let mut ascii = Vec::with_capacity((end - start) / 2);
                let mut q = start;
                while q < end {
                    ascii.push(data[q]);
                    q += 2;
                }
                if let Ok(s) = String::from_utf8(ascii) {
                    if is_board_string_token(&s) && seen.insert(s.clone()) {
                        report.smbios_strings.push(SmbiosString {
                            source: source.to_string(),
                            offset: start,
                            encoding: "utf16le",
                            value: s,
                        });
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

fn scan_source(source: &str, data: &[u8], report: &mut FirmwareParamsReport, seen_strings: &mut HashSet<String>) {
    report.sources_scanned += 1;
    report.raw_bytes_scanned = report.raw_bytes_scanned.saturating_add(data.len());
    let n = data.len();
    let mut i = 0usize;
    while i + 4 <= n {
        match data[i] {
            b'$' => {
                if i + 5 <= n && &data[i..i + 5] == b"$VBT " {
                    if report.vbt.len() < MAX_RESULTS {
                        if let Some(vbt) = parse_vbt(source, data, i) {
                            let dup = report.vbt.iter().any(|v| {
                                v.source == vbt.source
                                    && v.offset == vbt.offset
                                    && v.version == vbt.version
                            });
                            if !dup {
                                report.vbt.push(vbt);
                            }
                        }
                    }
                }
            }
            b'F' => {
                if &data[i..i + 4] == b"FSPH" {
                    if report.fsp.len() < MAX_RESULTS {
                        if let Some(fsp) = parse_fsp(source, data, i) {
                            let dup = report
                                .fsp
                                .iter()
                                .any(|f| f.source == fsp.source && f.offset == fsp.offset);
                            if !dup {
                                report.fsp.push(fsp);
                            }
                        }
                    }
                }
            }
            b'_' => {
                if &data[i..i + 4] == b"_SM_" {
                    if report.smbios_entry_points.len() < MAX_RESULTS {
                        if let Some(ep) = parse_smbios_entry_point(source, data, i, false) {
                            let dup = report
                                .smbios_entry_points
                                .iter()
                                .any(|e| e.source == ep.source && e.offset == ep.offset);
                            if !dup {
                                report.smbios_entry_points.push(ep);
                            }
                        }
                    }
                } else if i + 5 <= n && &data[i..i + 5] == b"_SM3_" {
                    if report.smbios_entry_points.len() < MAX_RESULTS {
                        if let Some(ep) = parse_smbios_entry_point(source, data, i, true) {
                            let dup = report
                                .smbios_entry_points
                                .iter()
                                .any(|e| e.source == ep.source && e.offset == ep.offset);
                            if !dup {
                                report.smbios_entry_points.push(ep);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    scan_hda_verbs(source, data, report);
    scan_smbios_strings(source, data, report, seen_strings);
}

fn fingerprint(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |s: &[u8]| {
        for &b in s {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    };
    feed(&(bytes.len() as u64).to_le_bytes());
    if bytes.len() <= 12_288 {
        feed(bytes);
    } else {
        feed(&bytes[..4096]);
        let mid = bytes.len() / 2;
        feed(&bytes[mid - 4096..mid + 4096]);
        feed(&bytes[bytes.len() - 4096..]);
    }
    h
}

pub fn scan_firmware_params(data: &[u8]) -> FirmwareParamsReport {
    let mut report = FirmwareParamsReport {
        platform: "generic",
        ..Default::default()
    };
    let mut seen_strings: HashSet<String> = HashSet::new();
    scan_source("image", data, &mut report, &mut seen_strings);

    let scan = scan_firmware(data);
    let mut seen_blobs: HashSet<u64> = HashSet::new();
    seen_blobs.insert(fingerprint(data));
    for p in scan.payloads.iter() {
        if !seen_blobs.insert(fingerprint(&p.bytes)) {
            continue;
        }
        scan_source(&p.logical_path, &p.bytes, &mut report, &mut seen_strings);
    }

    // Keep deterministic ordering.
    report.vbt.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));
    report
        .hda_pin_configs
        .sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));
    report
        .hda_subsystems
        .sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));
    report
        .hda_resets
        .sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));
    report
        .hda_codec_ids
        .sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));
    report.smbios_entry_points.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.offset.cmp(&b.offset))
    });
    report.smbios_strings.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then_with(|| a.offset.cmp(&b.offset))
    });
    report.fsp.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.offset.cmp(&b.offset)));

    if report.vbt.is_empty() {
        report
            .limitations
            .push("No valid VBT ($VBT ... + BIOS_DATA_BLOCK) structure detected.".to_string());
    }
    if report.hda_pin_configs.is_empty()
        && report.hda_subsystems.is_empty()
        && report.hda_resets.is_empty()
    {
        report.limitations.push(
            "No HDA 4-word verb groups (pin config 0x71c..0x71f, subsystem 0x720..0x723, reset 0x7ff) detected at 4-byte alignment."
                .to_string(),
        );
    }
    if report.smbios_entry_points.is_empty() && report.smbios_strings.is_empty() {
        report
            .limitations
            .push("No SMBIOS/DMI entry points or board part-number strings detected.".to_string());
    }
    if report.fsp.is_empty() {
        report
            .limitations
            .push("No valid FSP INFO_HEADER (FSPH) structure detected.".to_string());
    }
    if scan.payloads.is_empty() {
        report
            .limitations
            .push("No decompressed UEFI payloads were available for parameter scanning.".to_string());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_hda_group(out: &mut Vec<u8>, node: u8, verb_base: u16, value: u32) {
        for i in 0..4u32 {
            let w = ((node as u32) << 20)
                | (((verb_base + i as u16) as u32) << 8)
                | ((value >> (8 * i)) & 0xFF);
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    fn minimal_hda_table(codec: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let mut push = |node: u8, verb_base: u16, value: u32| {
            for i in 0..4u32 {
                let w = ((codec as u32) << 28)
                    | ((node as u32) << 20)
                    | (((verb_base + i as u16) as u32) << 8)
                    | ((value >> (8 * i)) & 0xFF);
                out.extend_from_slice(&w.to_le_bytes());
            }
        };
        push(1, 0x720, 0x14629d25);
        push(0x11, 0x71c, 0x4037d540);
        push(0x12, 0x71c, 0x41111110);
        push(0x14, 0x71c, 0x01014010);
        for _ in 0..4 {
            out.extend_from_slice(&0x17ff00u32.to_le_bytes());
        }
        out
    }

    #[test]
    fn hda_sentinel_neighbor_codec_id_is_rejected() {
        let mut data = vec![0u8; 16];
        data.extend_from_slice(&minimal_hda_table(0));
        // A real codec ID (0x10ec0892) near the table, followed by padding so it
        // is not itself directly adjacent to the 0xffffffff sentinel.
        data.extend_from_slice(&0x10ec0892u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        // Sentinel 0xffffffff followed by a syntactically plausible vendor ID
        // (0x11020011 = Creative vendor 0x1102) must not be reported.
        data.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        data.extend_from_slice(&0x11020011u32.to_le_bytes());
        let report = scan_firmware_params(&data);
        assert_eq!(report.hda_pin_configs.len(), 3, "{report:?}");
        assert_eq!(report.hda_subsystems.len(), 1, "{report:?}");
        assert_eq!(report.hda_resets.len(), 1, "{report:?}");
        assert!(
            report.hda_codec_ids.iter().any(|c| c.raw == 0x10ec0892),
            "expected real codec id: {:?}",
            report.hda_codec_ids
        );
        assert!(
            report.hda_codec_ids.iter().all(|c| c.raw != 0x11020011),
            "sentinel follower leaked into codec ids: {:?}",
            report.hda_codec_ids
        );
    }

    #[test]
    fn hda_codec_vendor_high_order_is_reported() {
        let mut data = Vec::new();
        data.extend_from_slice(&minimal_hda_table(0));
        // High half vendor 0x10ec, low half a non-vendor device id.
        data.extend_from_slice(&0x10ec1234u32.to_le_bytes());
        let report = scan_firmware_params(&data);
        let hit = report
            .hda_codec_ids
            .iter()
            .find(|c| c.vendor_id == 0x10ec && c.device_id == 0x1234)
            .expect("vendor-high codec id");
        assert_eq!(hit.order, "vendor_high");
    }

    #[test]
    fn isolated_hda_groups_are_rejected() {
        // Only a reset group and one pin group: not a contiguous verb table.
        let mut data = Vec::new();
        push_hda_group(&mut data, 0x11, 0x71c, 0x4037d540);
        for _ in 0..4 {
            data.extend_from_slice(&0x17ff00u32.to_le_bytes());
        }
        data.resize(data.len() + 128, 0);
        let report = scan_firmware_params(&data);
        assert!(report.hda_pin_configs.is_empty(), "{report:?}");
        assert!(report.hda_resets.is_empty(), "{report:?}");
        assert!(report
            .limitations
            .iter()
            .any(|l| l.starts_with("No HDA 4-word verb groups")));
    }

    #[test]
    fn fsp_header_component_attribute_is_decoded() {
        let mut fsp = vec![0u8; 80];
        fsp[0..4].copy_from_slice(b"FSPH");
        fsp[4..8].copy_from_slice(&80u32.to_le_bytes());
        fsp[10] = 35;
        fsp[11] = 6;
        fsp[12..16].copy_from_slice(&0x0c00d450u32.to_le_bytes());
        fsp[16..24].copy_from_slice(b"$RPLFSP$");
        fsp[24..28].copy_from_slice(&0x160000u32.to_le_bytes());
        fsp[28..32].copy_from_slice(&0xffd80000u32.to_le_bytes());
        fsp[32..34].copy_from_slice(&3u16.to_le_bytes());
        fsp[34..36].copy_from_slice(&0x2003u16.to_le_bytes());
        let report = scan_firmware_params(&fsp);
        assert_eq!(report.fsp.len(), 1, "{report:?}");
        let rec = &report.fsp[0];
        assert_eq!(rec.component_type, "FSPM");
        assert!(rec.component_release);
        assert!(rec.component_official);
        assert_eq!(rec.image_id, "$RPLFSP$");
    }

    #[test]
    fn smbios_entry_point_checksum_is_validated() {
        let mut sm3 = vec![0u8; 24];
        sm3[0..5].copy_from_slice(b"_SM3_");
        sm3[6] = 0x18;
        sm3[7] = 3;
        sm3[8] = 6;
        sm3[11] = 1;
        let sum: u8 = sm3.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        sm3[5] = 0u8.wrapping_sub(sum);
        let report = scan_firmware_params(&sm3);
        let ep = report
            .smbios_entry_points
            .iter()
            .find(|e| e.anchor == "_SM3_")
            .expect("sm3 entry point");
        assert!(ep.checksum_valid, "checksum should validate: {ep:?}");
        assert_eq!(ep.major, 3);
        assert_eq!(ep.minor, 6);
    }
}
