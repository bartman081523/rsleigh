//! UEFI firmware container, volume, FFS, section, compression, and AMD PSP parsers.
//!
//! Ported and adapted from REA UEFI analysis modules (`ML6/rea`, MIT License).

use flate2::read::ZlibDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;

pub mod autoport;
pub mod decompile;
pub mod fsp_gpio;
pub mod gpio;
pub mod hii;
pub mod nvram;
pub mod phoenix;

pub const FV_SIGNATURE: &[u8; 4] = b"_FVH";
pub const FFS1_GUID: &str = "7a9354d9-0468-444a-81ce-0bf617d890df";
pub const FFS2_GUID: &str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3";
pub const FFS3_GUID: &str = "5473c07a-3dcb-4dca-bd6f-1e9689e7349a";
pub const LZMA_CUSTOM_GUID: &str = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";
pub const LZMAF86_GUID: &str = "d42ae6bd-1352-4bfb-909a-ca72a6eae889";
pub const AMD_ZLIB_GUID: &str = "ce3233f5-2cd6-4d87-9152-4a238bb6d1c4";
pub const CRC32_GUIDED_GUID: &str = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083";
pub const TIANO_GUID: &str = "a31280ad-481e-41b6-95e8-127f4c984779";

const MAX_FV_SCAN_VOLUMES: usize = 256;
const MAX_SECTION_DEPTH: usize = 12;
const MAX_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;
const AMD_ZLIB_HDR_LEN: usize = 0x100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompressionKind {
    None,
    LzmaCustom,
    LzmaF86,
    AmdZlib,
    Crc32Guided,
    Tiano,
    EfiStandard,
    UnknownGuid,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockMapEntry {
    pub num_blocks: u32,
    pub length: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareVolume {
    pub logical_path: String,
    pub parent_logical_path: Option<String>,
    pub depth: usize,
    pub offset: usize,
    pub declared_length: u64,
    pub observed_length: usize,
    pub header_length: usize,
    pub file_system_guid: String,
    pub revision: u8,
    pub attributes: u32,
    pub erase_polarity_one: bool,
    pub header_checksum_valid: bool,
    pub ext_header_offset: u16,
    pub block_map: Vec<BlockMapEntry>,
    pub sha256: String,
    pub files: Vec<FfsFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FfsFile {
    pub logical_path: String,
    pub volume_offset: usize,
    pub offset: usize,
    pub header_length: usize,
    pub declared_length: u64,
    pub observed_length: usize,
    pub guid: String,
    pub type_code: u8,
    pub type_name: &'static str,
    pub attributes: u8,
    pub state: u8,
    pub header_checksum_valid: bool,
    pub file_checksum_valid: bool,
    pub data_valid: bool,
    pub ui_name: Option<String>,
    pub phase: &'static str,
    pub sha256: String,
    pub sections: Vec<FfsSection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FfsSection {
    pub logical_path: String,
    pub offset: usize,
    pub header_length: usize,
    pub declared_length: usize,
    pub observed_length: usize,
    pub type_code: u8,
    pub type_name: &'static str,
    pub compression: CompressionKind,
    pub compression_guid: Option<String>,
    pub decompressed_length: Option<usize>,
    pub decode_error: Option<String>,
    pub sha256: String,
    pub sub_volumes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PspEntry {
    pub entry_type: u32,
    pub size: u32,
    pub location: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PspDirectory {
    pub signature: String,
    pub offset: usize,
    pub checksum: u32,
    pub total_entries: u32,
    pub entries: Vec<PspEntry>,
}

#[derive(Debug, Clone)]
pub struct DecodedImageModule {
    pub guid: String,
    pub name: String,
    pub phase: &'static str,
    pub ffs_type: &'static str,
    pub section_type: u8,
    pub logical_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutableModuleSummary {
    pub guid: String,
    pub name: String,
    pub phase: &'static str,
    pub ffs_type: &'static str,
    pub container: &'static str,
    pub machine: String,
    pub subsystem: Option<u16>,
    pub code_bytes: usize,
    pub logical_path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct TeImage {
    pub machine: u16,
    pub num_sections: u8,
    pub stripped_size: u16,
    pub entry_rva: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub sections: Vec<TeSection>,
}

#[derive(Debug, Clone)]
pub struct TeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: usize,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirmwareScan {
    pub image_sha256: String,
    pub image_size: usize,
    pub volumes: Vec<FirmwareVolume>,
    pub psp_directories: Vec<PspDirectory>,
    pub modules: Vec<ExecutableModuleSummary>,
    pub phoenix: Option<phoenix::PhoenixSummary>,
    pub limitations: Vec<String>,
    #[serde(skip)]
    pub payloads: Vec<DecodedPayload>,
    #[serde(skip)]
    pub executable_modules: Vec<DecodedImageModule>,
}

#[derive(Debug, Clone)]
pub struct DecodedPayload {
    pub logical_path: String,
    pub bytes: Vec<u8>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

pub fn read_u24_le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 3)
        .map(|s| (s[0] as u32) | ((s[1] as u32) << 8) | ((s[2] as u32) << 16))
}

pub fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Format a 16-byte UEFI mixed-endian GUID into lowercase `8-4-4-4-12` hex.
pub fn format_guid_le(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

pub fn compression_kind_for_guid(guid: &str) -> CompressionKind {
    match guid {
        LZMA_CUSTOM_GUID => CompressionKind::LzmaCustom,
        LZMAF86_GUID => CompressionKind::LzmaF86,
        AMD_ZLIB_GUID => CompressionKind::AmdZlib,
        CRC32_GUIDED_GUID => CompressionKind::Crc32Guided,
        TIANO_GUID => CompressionKind::Tiano,
        _ => CompressionKind::UnknownGuid,
    }
}

pub fn ffs_type_name(code: u8) -> &'static str {
    match code {
        0x01 => "RAW",
        0x02 => "FREEFORM",
        0x03 => "SECURITY_CORE",
        0x04 => "PEI_CORE",
        0x05 => "DXE_CORE",
        0x06 => "PEIM",
        0x07 => "DRIVER",
        0x08 => "COMBINED_PEIM_DRIVER",
        0x09 => "APPLICATION",
        0x0A => "SMM",
        0x0B => "FIRMWARE_VOLUME_IMAGE",
        0x0C => "COMBINED_SMM_DXE",
        0x0D => "SMM_CORE",
        0x0E => "MM_STANDALONE",
        0x0F => "MM_CORE_STANDALONE",
        0xF0 => "FFS_PAD",
        _ => "UNKNOWN",
    }
}

pub fn section_type_name(code: u8) -> &'static str {
    match code {
        0x01 => "COMPRESSION",
        0x02 => "GUID_DEFINED",
        0x03 => "DISPOSABLE",
        0x10 => "PE32",
        0x11 => "PIC",
        0x12 => "TE",
        0x13 => "DXE_DEPEX",
        0x14 => "VERSION",
        0x15 => "USER_INTERFACE",
        0x16 => "COMPATIBILITY16",
        0x17 => "FIRMWARE_VOLUME_IMAGE",
        0x18 => "FREEFORM_SUBTYPE_GUID",
        0x19 => "RAW",
        0x1B => "PEI_DEPEX",
        0x1C => "SMM_DEPEX",
        _ => "UNKNOWN",
    }
}

pub fn classify_phase(ffs_type: u8, name: &str) -> &'static str {
    match ffs_type {
        0x03 => "SEC",
        0x04 | 0x06 | 0x08 => "PEI",
        0x0A | 0x0C | 0x0D | 0x0E | 0x0F => "SMM",
        0x09 => "APP",
        0x05 | 0x07 => {
            if name.ends_with("Smm") || name.contains("SmmInit") || name.contains("SmmDispatcher") {
                "SMM"
            } else {
                "DXE"
            }
        }
        0x02 => {
            if name.ends_with("Pei") {
                "PEI"
            } else if name.ends_with("Smm") {
                "SMM"
            } else if name.ends_with("Dxe") {
                "DXE"
            } else {
                "MISC"
            }
        }
        _ => "MISC",
    }
}

/// Undo EDK II's LZMAF86 (`x86 E8/E9` BCJ) post-decompression address transform.
pub fn undo_uefi_x86_branch_filter(buf: &mut [u8]) {
    const K_MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
    const K_MASK_TO_BIT_NUMBER: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    if buf.len() < 5 {
        return;
    }
    let limit = buf.len() - 5;
    let mut state: u32 = 0;
    let mut buffer_pos: usize = 0;
    let mut prev_pos: isize = -1;
    while buffer_pos <= limit {
        let byte = buf[buffer_pos];
        if byte == 0xE8 || byte == 0xE9 {
            let distance = buffer_pos as isize - prev_pos;
            prev_pos = buffer_pos as isize;
            if distance > 5 {
                state = 0;
            } else {
                let mut i = 1;
                while i < distance {
                    state &= 0x777;
                    state <<= 1;
                    i += 1;
                }
            }
            let b = buf[buffer_pos + 4];
            if (b == 0x00 || b == 0xFF)
                && K_MASK_TO_ALLOWED_STATUS[((state >> 1) & 0x7) as usize]
            {
                let mut src = ((buf[buffer_pos + 4] as u32) << 24)
                    | ((buf[buffer_pos + 3] as u32) << 16)
                    | ((buf[buffer_pos + 2] as u32) << 8)
                    | (buf[buffer_pos + 1] as u32);
                loop {
                    let dest = src.wrapping_sub((buffer_pos + 5) as u32);
                    if state == 0 {
                        src = dest;
                        break;
                    }
                    let index = K_MASK_TO_BIT_NUMBER[(state >> 1) as usize];
                    let check = ((dest >> (24 - index * 8)) & 0xFF) as u8;
                    if check != 0x00 && check != 0xFF {
                        src = dest;
                        break;
                    }
                    src = dest ^ ((1u32 << (32 - index * 8)).wrapping_sub(1));
                }
                buf[buffer_pos + 1] = (src & 0xFF) as u8;
                buf[buffer_pos + 2] = ((src >> 8) & 0xFF) as u8;
                buf[buffer_pos + 3] = ((src >> 16) & 0xFF) as u8;
                buf[buffer_pos + 4] = if ((src >> 24) & 0x01) != 0 { 0xFF } else { 0x00 };
                buffer_pos += 5;
            } else {
                buffer_pos += 1;
                state = (state << 1) | 1;
            }
        } else {
            buffer_pos += 1;
            state <<= 1;
        }
    }
}

pub fn decompress_section(kind: CompressionKind, payload: &[u8]) -> Result<Vec<u8>, String> {
    match kind {
        CompressionKind::LzmaCustom | CompressionKind::LzmaF86 => {
            if payload.len() < 14 {
                return Err("LZMA stream shorter than 14 bytes".to_string());
            }
            if let Some(uncompressed_size) = read_u64_le(payload, 5) {
                if uncompressed_size != u64::MAX && uncompressed_size as usize > MAX_DECOMPRESS_BYTES
                {
                    return Err(format!(
                        "LZMA uncompressed size {uncompressed_size} exceeds cap {MAX_DECOMPRESS_BYTES}"
                    ));
                }
            }
            let mut out = Vec::new();
            let mut cursor = std::io::Cursor::new(payload);
            lzma_rs::lzma_decompress(&mut cursor, &mut out)
                .map_err(|e| format!("LZMA decompress failed: {e}"))?;
            if out.len() > MAX_DECOMPRESS_BYTES {
                return Err("LZMA output exceeded cap".to_string());
            }
            if kind == CompressionKind::LzmaF86 {
                undo_uefi_x86_branch_filter(&mut out);
            }
            Ok(out)
        }
        CompressionKind::AmdZlib => {
            if payload.len() <= AMD_ZLIB_HDR_LEN + 2 {
                return Err("AMD ZLIB section shorter than 0x102 bytes".to_string());
            }
            let compressed_size = read_u32_le(payload, 0x14).unwrap_or(0) as usize;
            let start = AMD_ZLIB_HDR_LEN;
            let end = if compressed_size > 0 && start + compressed_size <= payload.len() {
                start + compressed_size
            } else {
                payload.len()
            };
            let mut decoder = ZlibDecoder::new(&payload[start..end]);
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((MAX_DECOMPRESS_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("AMD ZLIB inflate failed: {e}"))?;
            if out.len() > MAX_DECOMPRESS_BYTES {
                return Err("AMD ZLIB output exceeded cap".to_string());
            }
            Ok(out)
        }
        CompressionKind::EfiStandard => {
            // Legacy `EFI_SECTION_COMPRESSION` alg=1 is ambiguous: PI spec uses
            // EFI Standard (pbit=4), but AMI Aptio IV encodes Tiano (pbit=5).
            // Try Tiano first (the observed AMI variant), then EFI Standard.
            decompress_efi_tiano(payload, true)
                .or_else(|_| decompress_efi_tiano(payload, false))
        }
        CompressionKind::Tiano => {
            decompress_efi_tiano(payload, true)
                .or_else(|_| decompress_efi_tiano(payload, false))
        }
        _ => Err(format!("no decoder implemented for {:?}", kind)),
    }
}

/// Decompress a legacy EFI/Tiano (`EFI_SECTION_COMPRESSION`, type 0x01) stream.
///
/// Layout: `u32 comp_size_le`, `u32 orig_size_le`, followed by `comp_size` bytes
/// of bit-packed Huffman/LZ data. `tiano` selects `mPbit = 5` (Tiano, used by
/// AMI Aptio IV `alg=1` sections); `false` selects `mPbit = 4` (EFI Standard).
/// Port of EDK2 `BaseTools/Source/C/Common/Decompress.c`.
pub fn decompress_efi_tiano(payload: &[u8], tiano: bool) -> Result<Vec<u8>, String> {
    const BITBUFSIZ: u32 = 32;
    const MAXMATCH: usize = 256;
    const THRESHOLD: usize = 3;
    const CODE_BIT: usize = 16;
    const NC: usize = 0xff + MAXMATCH + 2 - THRESHOLD; // 510
    const CBIT: u32 = 9;
    const EFIPBIT: u32 = 4;
    const MAXPBIT: u32 = 5;
    const TBIT: u32 = 5;
    const MAXNP: usize = (1usize << MAXPBIT) - 1; // 31
    const NT: usize = CODE_BIT + 3; // 19
    const NPT: usize = if NT > MAXNP { NT } else { MAXNP }; // 31

    if payload.len() < 8 {
        return Err("EFI/Tiano stream shorter than 8 bytes".to_string());
    }
    let comp_size = read_u32_le(payload, 0).unwrap_or(0) as usize;
    let orig_size = read_u32_le(payload, 4).unwrap_or(0) as usize;
    if comp_size.checked_add(8).map_or(true, |end| end > payload.len()) {
        return Err(format!(
            "EFI/Tiano comp_size {comp_size} + 8 exceeds payload len {}",
            payload.len()
        ));
    }
    if orig_size > MAX_DECOMPRESS_BYTES {
        return Err(format!(
            "EFI/Tiano orig_size {orig_size} exceeds cap {MAX_DECOMPRESS_BYTES}"
        ));
    }
    if orig_size == 0 {
        return Ok(Vec::new());
    }

    #[derive(Clone, Copy)]
    enum Slot {
        Table(usize),
        Left(usize),
        Right(usize),
    }

    struct Sd<'a> {
        src: &'a [u8],
        dst: Vec<u8>,
        out_buf: usize,
        in_buf: usize,
        bit_count: u32,
        bit_buf: u32,
        sub_bit_buf: u32,
        block_size: usize,
        comp_size: usize,
        orig_size: usize,
        pbit: u32,
        bad_table: bool,
        left: [u16; 2 * NC - 1],
        right: [u16; 2 * NC - 1],
        c_len: [u8; NC],
        pt_len: [u8; NPT],
        c_table: [u16; 4096],
        pt_table: [u16; 256],
    }

    impl<'a> Sd<'a> {
        fn fill_buf(&mut self, mut num_bits: u32) {
            self.bit_buf = ((self.bit_buf as u64) << num_bits) as u32;
            while num_bits > self.bit_count {
                num_bits -= self.bit_count;
                self.bit_buf |= ((self.sub_bit_buf as u64) << num_bits) as u32;
                if self.comp_size > 0 {
                    self.comp_size -= 1;
                    self.sub_bit_buf = self.src[self.in_buf] as u32;
                    self.in_buf += 1;
                    self.bit_count = 8;
                } else {
                    self.sub_bit_buf = 0;
                    self.bit_count = 8;
                }
            }
            self.bit_count -= num_bits;
            self.bit_buf |= self.sub_bit_buf >> self.bit_count;
        }

        fn get_bits(&mut self, num_bits: u32) -> u32 {
            if num_bits == 0 {
                return 0;
            }
            let out = self.bit_buf >> (BITBUFSIZ - num_bits);
            self.fill_buf(num_bits);
            out
        }

        fn read_slot(&self, slot: Slot, table: &[u16]) -> u16 {
            match slot {
                Slot::Table(i) => table[i],
                Slot::Left(i) => self.left[i],
                Slot::Right(i) => self.right[i],
            }
        }

        fn write_slot(&mut self, slot: Slot, table: &mut [u16], value: u16) {
            match slot {
                Slot::Table(i) => table[i] = value,
                Slot::Left(i) => self.left[i] = value,
                Slot::Right(i) => self.right[i] = value,
            }
        }

        fn make_table(&mut self, num_char: usize, is_c_table: bool, table_bits: u32) -> bool {
            let mut count = [0u16; 17];
            let mut weight = [0u16; 17];
            let mut start = [0u16; 18];

            for i in 0..num_char {
                let l = if is_c_table { self.c_len[i] } else { self.pt_len[i] };
                if l > 16 {
                    return false;
                }
                count[l as usize] += 1;
            }
            start[1] = 0;
            for i in 1..=16 {
                start[i + 1] = start[i].wrapping_add(count[i].wrapping_shl(16 - i as u32));
            }
            if start[17] != 0 {
                return false;
            }

            let ju_bits = 16 - table_bits;
            for i in 1..=table_bits as usize {
                start[i] >>= ju_bits;
                weight[i] = 1u16 << (table_bits as usize - i);
            }
            for i in (table_bits as usize + 1)..=16 {
                weight[i] = 1u16 << (16 - i);
            }

            let mut table: Vec<u16> = if is_c_table {
                self.c_table.to_vec()
            } else {
                self.pt_table.to_vec()
            };

            let mut index = (start[table_bits as usize + 1] >> ju_bits) as usize;
            if index != 0 {
                let index3 = 1usize << table_bits;
                while index != index3 {
                    table[index] = 0;
                    index += 1;
                }
            }

            let mut avail = num_char as u16;
            let mask: u16 = 1u16 << (15 - table_bits);
            let max_table_length: usize = 1usize << table_bits;

            for ch in 0..num_char {
                let len = if is_c_table { self.c_len[ch] } else { self.pt_len[ch] } as usize;
                if len == 0 || len >= 17 {
                    continue;
                }
                let next_code = start[len].wrapping_add(weight[len]);
                if len <= table_bits as usize {
                    let s = start[len] as usize;
                    let n = next_code as usize;
                    if s >= n || n > max_table_length {
                        return false;
                    }
                    for entry in &mut table[s..n] {
                        *entry = ch as u16;
                    }
                } else {
                    let mut index3 = start[len];
                    let mut slot = Slot::Table((index3 >> ju_bits) as usize);
                    let mut remaining = len - table_bits as usize;
                    while remaining != 0 {
                        if self.read_slot(slot, &table) == 0 {
                            if avail as usize >= self.left.len() {
                                return false;
                            }
                            let new_node = avail;
                            self.left[new_node as usize] = 0;
                            self.right[new_node as usize] = 0;
                            self.write_slot(slot, &mut table, new_node);
                            avail += 1;
                        }
                        let p = self.read_slot(slot, &table) as usize;
                        slot = if (index3 & mask) != 0 {
                            Slot::Right(p)
                        } else {
                            Slot::Left(p)
                        };
                        index3 <<= 1;
                        remaining -= 1;
                    }
                    self.write_slot(slot, &mut table, ch as u16);
                }
                start[len] = next_code;
            }

            if is_c_table {
                self.c_table.copy_from_slice(&table[..4096]);
            } else {
                self.pt_table.copy_from_slice(&table[..256]);
            }
            true
        }

        fn decode_p(&mut self) -> u32 {
            let mut val = self.pt_table[(self.bit_buf >> (BITBUFSIZ - 8)) as usize] as usize;
            if val >= MAXNP {
                let mut mask = 1u32 << (BITBUFSIZ - 1 - 8);
                loop {
                    if (self.bit_buf & mask) != 0 {
                        val = self.right[val] as usize;
                    } else {
                        val = self.left[val] as usize;
                    }
                    mask >>= 1;
                    if val < MAXNP {
                        break;
                    }
                }
            }
            self.fill_buf(self.pt_len[val] as u32);
            let mut pos = val as u32;
            if val > 1 {
                pos = (1u32 << (val - 1)) + self.get_bits((val - 1) as u32);
            }
            pos
        }

        fn read_pt_len(&mut self, nn: usize, nbit: u32, special: i32) -> bool {
            let number = self.get_bits(nbit) as usize;
            if number == 0 {
                let char_c = self.get_bits(nbit) as u16;
                for entry in self.pt_table.iter_mut() {
                    *entry = char_c;
                }
                for entry in self.pt_len.iter_mut() {
                    *entry = 0;
                }
                return true;
            }

            let mut index = 0usize;
            while index < number && index < NPT {
                let mut char_c = (self.bit_buf >> (BITBUFSIZ - 3)) as u16;
                if char_c == 7 {
                    let mut mask = 1u32 << (BITBUFSIZ - 1 - 3);
                    while (mask & self.bit_buf) != 0 {
                        mask >>= 1;
                        char_c += 1;
                    }
                }
                self.fill_buf(if char_c < 7 { 3 } else { (char_c - 3) as u32 });
                self.pt_len[index] = char_c as u8;
                index += 1;

                if special >= 0 && index == special as usize {
                    let mut cc = self.get_bits(2) as i32;
                    cc -= 1;
                    while cc >= 0 && index < NPT {
                        self.pt_len[index] = 0;
                        index += 1;
                        cc -= 1;
                    }
                }
            }
            while index < nn && index < NPT {
                self.pt_len[index] = 0;
                index += 1;
            }
            self.make_table(nn, false, 8)
        }

        fn read_c_len(&mut self) -> bool {
            let number = self.get_bits(CBIT) as usize;
            if number == 0 {
                let char_c = self.get_bits(CBIT) as u16;
                for entry in self.c_len.iter_mut() {
                    *entry = 0;
                }
                for entry in self.c_table.iter_mut() {
                    *entry = char_c;
                }
                return true;
            }

            let mut index = 0usize;
            while index < number {
                let mut char_c =
                    self.pt_table[(self.bit_buf >> (BITBUFSIZ - 8)) as usize] as usize;
                if char_c >= NT {
                    let mut mask = 1u32 << (BITBUFSIZ - 1 - 8);
                    loop {
                        if (self.bit_buf & mask) != 0 {
                            char_c = self.right[char_c] as usize;
                        } else {
                            char_c = self.left[char_c] as usize;
                        }
                        mask >>= 1;
                        if char_c < NT {
                            break;
                        }
                    }
                }
                self.fill_buf(self.pt_len[char_c] as u32);
                if char_c <= 2 {
                    let count = match char_c {
                        0 => 1usize,
                        1 => (self.get_bits(4) + 3) as usize,
                        _ => (self.get_bits(CBIT) + 20) as usize,
                    };
                    for _ in 0..count {
                        if index < NC {
                            self.c_len[index] = 0;
                        }
                        index += 1;
                    }
                } else {
                    if index < NC {
                        self.c_len[index] = (char_c - 2) as u8;
                    }
                    index += 1;
                }
            }
            while index < NC {
                self.c_len[index] = 0;
                index += 1;
            }
            self.make_table(NC, true, 12)
        }

        fn decode_c(&mut self) -> u16 {
            if self.block_size == 0 {
                self.block_size = self.get_bits(16) as usize;
                if !self.read_pt_len(NT, TBIT, 3) {
                    self.bad_table = true;
                    return 0;
                }
                if !self.read_c_len() {
                    self.bad_table = true;
                    return 0;
                }
                if !self.read_pt_len(MAXNP, self.pbit, -1) {
                    self.bad_table = true;
                    return 0;
                }
            }

            self.block_size = self.block_size.saturating_sub(1);
            let mut index2 = self.c_table[(self.bit_buf >> (BITBUFSIZ - 12)) as usize] as usize;
            if index2 >= NC {
                let mut mask = 1u32 << (BITBUFSIZ - 1 - 12);
                loop {
                    if (self.bit_buf & mask) != 0 {
                        index2 = self.right[index2] as usize;
                    } else {
                        index2 = self.left[index2] as usize;
                    }
                    mask >>= 1;
                    if index2 < NC {
                        break;
                    }
                }
            }
            self.fill_buf(self.c_len[index2] as u32);
            index2 as u16
        }

        fn decode(&mut self) {
            loop {
                let char_c = self.decode_c();
                if self.bad_table {
                    return;
                }
                if char_c < 256 {
                    if self.out_buf >= self.orig_size {
                        return;
                    }
                    self.dst[self.out_buf] = char_c as u8;
                    self.out_buf += 1;
                    if self.out_buf >= self.orig_size {
                        return;
                    }
                } else {
                    let mut bytes_remain =
                        char_c as i32 - (0xff + 1 - THRESHOLD as i32);
                    let pos = self.decode_p();
                    let mut data_idx = self.out_buf as isize - pos as isize - 1;
                    bytes_remain -= 1;
                    while bytes_remain >= 0 {
                        if self.out_buf >= self.orig_size {
                            return;
                        }
                        if data_idx < 0 || data_idx >= self.orig_size as isize {
                            self.bad_table = true;
                            return;
                        }
                        self.dst[self.out_buf] = self.dst[data_idx as usize];
                        self.out_buf += 1;
                        data_idx += 1;
                        bytes_remain -= 1;
                    }
                    if self.out_buf >= self.orig_size {
                        return;
                    }
                }
            }
        }
    }

    let mut sd = Sd {
        src: &payload[8..8 + comp_size],
        dst: vec![0u8; orig_size],
        out_buf: 0,
        in_buf: 0,
        bit_count: 0,
        bit_buf: 0,
        sub_bit_buf: 0,
        block_size: 0,
        comp_size,
        orig_size,
        pbit: if tiano { MAXPBIT } else { EFIPBIT },
        bad_table: false,
        left: [0u16; 2 * NC - 1],
        right: [0u16; 2 * NC - 1],
        c_len: [0u8; NC],
        pt_len: [0u8; NPT],
        c_table: [0u16; 4096],
        pt_table: [0u16; 256],
    };
    sd.fill_buf(BITBUFSIZ);
    sd.decode();
    if sd.bad_table {
        return Err("EFI/Tiano decompress failed: bad Huffman table or match distance".to_string());
    }
    Ok(sd.dst)
}

pub fn parse_te_image(bytes: &[u8]) -> Option<TeImage> {
    if bytes.len() < 40 || &bytes[0..2] != b"VZ" {
        return None;
    }
    let machine = read_u16_le(bytes, 2)?;
    let num_sections = bytes[4];
    let stripped_size = read_u16_le(bytes, 6)?;
    let entry_rva = read_u32_le(bytes, 8)?;
    let base_of_code = read_u32_le(bytes, 12)?;
    let image_base = read_u64_le(bytes, 16)?;
    let adj = stripped_size.saturating_sub(40) as usize;
    let mut sections = Vec::new();
    for i in 0..num_sections as usize {
        let off = 40 + i * 40;
        let Some(hdr) = bytes.get(off..off + 40) else {
            break;
        };
        let raw_name = hdr[0..8]
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect::<String>();
        let virtual_size = read_u32_le(hdr, 8).unwrap_or(0);
        let virtual_address = read_u32_le(hdr, 12).unwrap_or(0);
        let raw_size = read_u32_le(hdr, 16).unwrap_or(0);
        let ptr_raw = read_u32_le(hdr, 20).unwrap_or(0) as usize;
        let characteristics = read_u32_le(hdr, 36).unwrap_or(0);
        let file_off = ptr_raw.saturating_sub(adj);
        sections.push(TeSection {
            name: raw_name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset: file_off,
            characteristics,
        });
    }
    Some(TeImage {
        machine,
        num_sections,
        stripped_size,
        entry_rva,
        base_of_code,
        image_base,
        sections,
    })
}

pub fn machine_name(machine: u16) -> String {
    match machine {
        0x8664 => "x86-64".to_string(),
        0x014c => "x86-32".to_string(),
        0xaa64 => "aarch64".to_string(),
        0x01c4 | 0x01c0 | 0x01c2 => "arm32".to_string(),
        0x5064 => "riscv64".to_string(),
        other => format!("0x{other:04x}"),
    }
}

/// Detect whether `bytes` is a UEFI PE (`IMAGE_SUBSYSTEM_EFI_*` = 10..=13) or Terse Executable (`VZ`).
pub fn is_efi_executable(bytes: &[u8]) -> bool {
    if parse_te_image(bytes).is_some() {
        return true;
    }
    if let Ok(goblin::Object::PE(pe)) = goblin::Object::parse(bytes) {
        if let Some(opt) = pe.header.optional_header {
            return matches!(opt.windows_fields.subsystem, 10..=13);
        }
    }
    false
}

/// Inspect standalone PE or TE executable header info for summaries.
pub fn executable_summary_info(bytes: &[u8]) -> Option<(&'static str, String, Option<u16>)> {
    if let Some(te) = parse_te_image(bytes) {
        return Some(("TE", machine_name(te.machine), None));
    }
    if let Ok(goblin::Object::PE(pe)) = goblin::Object::parse(bytes) {
        let machine = machine_name(pe.header.coff_header.machine);
        let subsystem = pe
            .header
            .optional_header
            .map(|o| o.windows_fields.subsystem);
        return Some(("PE", machine, subsystem));
    }
    None
}

pub fn scan_psp_directories(data: &[u8]) -> Vec<PspDirectory> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    for sig in [b"$PSP", b"$PL2", b"$BHD", b"$BL2"] {
        for (idx, win) in data.windows(4).enumerate() {
            if win != sig || !seen.insert(idx) {
                continue;
            }
            if idx + 16 > data.len() {
                continue;
            }
            let checksum = read_u32_le(data, idx + 4).unwrap_or(0);
            let total = read_u32_le(data, idx + 8).unwrap_or(0);
            if total == 0 || total > 512 {
                continue;
            }
            let entry_bytes = idx + 16 + (total as usize) * 16;
            if entry_bytes > data.len() {
                continue;
            }
            let mut entries = Vec::with_capacity(total as usize);
            for i in 0..total as usize {
                let eoff = idx + 16 + i * 16;
                let entry_type = read_u32_le(data, eoff).unwrap_or(0);
                let size = read_u32_le(data, eoff + 4).unwrap_or(0);
                let location = read_u64_le(data, eoff + 8).unwrap_or(0);
                entries.push(PspEntry {
                    entry_type,
                    size,
                    location,
                });
            }
            dirs.push(PspDirectory {
                signature: String::from_utf8_lossy(sig).into_owned(),
                offset: idx,
                checksum,
                total_entries: total,
                entries,
            });
        }
    }
    dirs.sort_by_key(|d| d.offset);
    dirs
}

struct ScanState {
    volumes: Vec<FirmwareVolume>,
    payloads: Vec<DecodedPayload>,
    executable_modules: Vec<DecodedImageModule>,
    module_summaries: Vec<ExecutableModuleSummary>,
    limitations: Vec<String>,
    seen_payloads: HashSet<String>,
}

impl ScanState {
    fn note_limitation(&mut self, msg: String) {
        if self.limitations.len() < 128 && !self.limitations.contains(&msg) {
            self.limitations.push(msg);
        }
    }

    fn record_payload(&mut self, path: &str, bytes: &[u8]) {
        if bytes.is_empty() || !self.seen_payloads.insert(path.to_string()) {
            return;
        }
        self.payloads.push(DecodedPayload {
            logical_path: path.to_string(),
            bytes: bytes.to_vec(),
        });
    }
}

pub fn scan_firmware(data: &[u8]) -> FirmwareScan {
    let mut state = ScanState {
        volumes: Vec::new(),
        payloads: Vec::new(),
        executable_modules: Vec::new(),
        module_summaries: Vec::new(),
        limitations: Vec::new(),
        seen_payloads: HashSet::new(),
    };

    scan_volumes_in_region(&mut state, data, 0, None, "root", false);
    let psp_directories = scan_psp_directories(data);
    let phoenix = phoenix::probe_phoenix_summary(data);

    // Deduplicate module summaries only if exact same logical_path.
    FirmwareScan {
        image_sha256: sha256_hex(data),
        image_size: data.len(),
        volumes: state.volumes,
        psp_directories,
        modules: state.module_summaries,
        phoenix,
        limitations: state.limitations,
        payloads: state.payloads,
        executable_modules: state.executable_modules,
    }
}

fn validate_fv_header_at(region: &[u8], fv_start: usize) -> Option<(u64, usize, String, u8, u32, u16, bool, Vec<BlockMapEntry>)> {
    if fv_start + 0x38 > region.len() {
        return None;
    }
    if region.get(fv_start + 0x28..fv_start + 0x2C)? != FV_SIGNATURE {
        return None;
    }
    let fs_guid = format_guid_le(&region[fv_start + 0x10..fv_start + 0x20])?;
    let fv_length = read_u64_le(region, fv_start + 0x20)?;
    let attributes = read_u32_le(region, fv_start + 0x2C)?;
    let header_length = read_u16_le(region, fv_start + 0x30)? as usize;
    let checksum = read_u16_le(region, fv_start + 0x32)?;
    let ext_header_offset = read_u16_le(region, fv_start + 0x34)?;
    let revision = region[fv_start + 0x37];

    if (revision != 1 && revision != 2) || header_length < 0x38 || header_length % 8 != 0 {
        return None;
    }
    if fv_start + header_length > region.len() {
        return None;
    }
    if fv_length < header_length as u64 {
        return None;
    }

    // Header checksum: 16-bit LE words must sum to 0 mod 65536.
    let mut sum: u16 = 0;
    for off in (0..header_length).step_by(2) {
        let word = read_u16_le(region, fv_start + off).unwrap_or(0);
        sum = sum.wrapping_add(word);
    }
    let checksum_valid = sum == 0;
    let _ = checksum;

    // Parse BlockMap starting at +0x38 until (0, 0).
    let mut block_map = Vec::new();
    let mut bpos = fv_start + 0x38;
    let mut valid_terminator = false;
    while bpos + 8 <= fv_start + header_length {
        let num_blocks = read_u32_le(region, bpos).unwrap_or(0);
        let block_len = read_u32_le(region, bpos + 4).unwrap_or(0);
        bpos += 8;
        if num_blocks == 0 && block_len == 0 {
            valid_terminator = true;
            break;
        }
        block_map.push(BlockMapEntry {
            num_blocks,
            length: block_len,
        });
    }
    if !valid_terminator || block_map.is_empty() {
        return None;
    }
    // Reject obvious false positives unless FS GUID is known OR checksum is valid with aligned blocks.
    let known_fs = fs_guid == FFS1_GUID || fs_guid == FFS2_GUID || fs_guid == FFS3_GUID;
    if !known_fs && !checksum_valid {
        return None;
    }
    let erase_polarity_one = (attributes & 0x0000_0800) != 0;
    Some((
        fv_length,
        header_length,
        fs_guid,
        revision,
        attributes,
        ext_header_offset,
        erase_polarity_one,
        block_map,
    ))
}

fn scan_volumes_in_region(
    state: &mut ScanState,
    region: &[u8],
    depth: usize,
    parent_logical_path: Option<&str>,
    prefix: &str,
    embedded_probe: bool,
) -> Vec<String> {
    if depth > MAX_SECTION_DEPTH || state.volumes.len() >= MAX_FV_SCAN_VOLUMES || region.len() < 0x48 {
        return Vec::new();
    }

    let mut found_paths = Vec::new();
    let mut pos = 0usize;
    while pos + 0x38 <= region.len() {
        if state.volumes.len() >= MAX_FV_SCAN_VOLUMES {
            state.note_limitation(format!("Volume scan cap {MAX_FV_SCAN_VOLUMES} reached"));
            break;
        }
        let Some(rel) = region[pos..].windows(4).position(|w| w == FV_SIGNATURE) else {
            break;
        };
        let sig_at = pos + rel;
        if sig_at < 0x28 {
            pos = sig_at + 4;
            continue;
        }
        let fv_start = sig_at - 0x28;
        let Some((
            fv_length,
            header_length,
            fs_guid,
            revision,
            attributes,
            ext_header_offset,
            erase_polarity_one,
            block_map,
        )) = validate_fv_header_at(region, fv_start)
        else {
            pos = sig_at + 4;
            continue;
        };

        let observed_end = (fv_start as u64)
            .saturating_add(fv_length)
            .min(region.len() as u64) as usize;
        let observed_len = observed_end.saturating_sub(fv_start);
        let logical_path = if parent_logical_path.is_some() {
            format!("{prefix}/FV@0x{fv_start:x}")
        } else {
            format!("FV@0x{fv_start:x}")
        };

        let mut header_sum: u16 = 0;
        for off in (0..header_length).step_by(2) {
            header_sum = header_sum.wrapping_add(read_u16_le(region, fv_start + off).unwrap_or(0));
        }

        let vol_idx = state.volumes.len();
        let vol = FirmwareVolume {
            logical_path: logical_path.clone(),
            parent_logical_path: parent_logical_path.map(str::to_string),
            depth,
            offset: fv_start,
            declared_length: fv_length,
            observed_length: observed_len,
            header_length,
            file_system_guid: fs_guid.clone(),
            revision,
            attributes,
            erase_polarity_one,
            header_checksum_valid: header_sum == 0,
            ext_header_offset,
            block_map,
            sha256: sha256_hex(&region[fv_start..observed_end]),
            files: Vec::new(),
        };
        state.volumes.push(vol);
        found_paths.push(logical_path.clone());

        if fs_guid == FFS1_GUID || fs_guid == FFS2_GUID || fs_guid == FFS3_GUID {
            let mut file_area_start = fv_start + header_length;
            if ext_header_offset as usize >= header_length
                && fv_start + ext_header_offset as usize + 20 <= observed_end
            {
                let ext_size =
                    read_u32_le(region, fv_start + ext_header_offset as usize + 16).unwrap_or(0)
                        as usize;
                let candidate = fv_start + ext_header_offset as usize + ext_size;
                let aligned = align_up(candidate - fv_start, 8) + fv_start;
                if aligned <= observed_end {
                    file_area_start = aligned;
                }
            }
            let files = walk_ffs_files(
                state,
                &region[fv_start..observed_end],
                fv_start,
                file_area_start - fv_start,
                &logical_path,
                erase_polarity_one,
                fs_guid == FFS3_GUID,
                depth,
            );
            state.volumes[vol_idx].files = files;
        } else {
            state.note_limitation(format!(
                "Volume {logical_path} uses non-FFS1/2/3 filesystem GUID {fs_guid}"
            ));
        }

        pos = observed_end.max(sig_at + 4);
        if embedded_probe && fv_start == 0 {
            break;
        }
    }
    found_paths
}

fn align_up(value: usize, alignment: usize) -> usize {
    if alignment <= 1 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value + (alignment - rem)
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_ffs_files(
    state: &mut ScanState,
    fv_bytes: &[u8],
    fv_base_offset: usize,
    start_local: usize,
    vol_logical_path: &str,
    erase_polarity_one: bool,
    is_ffs3: bool,
    depth: usize,
) -> Vec<FfsFile> {
    let mut files = Vec::new();
    let erased_byte = if erase_polarity_one { 0xFF } else { 0x00 };
    let mut cursor = align_up(start_local, 8);

    while cursor + 24 <= fv_bytes.len() {
        let hdr = &fv_bytes[cursor..cursor + 24];
        if hdr.iter().all(|&b| b == erased_byte) {
            break;
        }
        let guid = format_guid_le(&hdr[0..16]).unwrap_or_else(|| "invalid".to_string());
        let type_code = hdr[18];
        let attributes = hdr[19];
        let size24 = read_u24_le(hdr, 20).unwrap_or(0) as u64;
        let raw_state = hdr[23];

        let large_file = is_ffs3 && (attributes & 0x01) != 0 && size24 == 0x00FF_FFFF;
        let (header_len, declared_len) = if large_file {
            if cursor + 32 > fv_bytes.len() {
                break;
            }
            let ext_size = read_u64_le(fv_bytes, cursor + 24).unwrap_or(0);
            (32usize, ext_size)
        } else {
            (24usize, size24)
        };

        if declared_len < header_len as u64 {
            break;
        }

        let file_end = (cursor as u64)
            .saturating_add(declared_len)
            .min(fv_bytes.len() as u64) as usize;
        let observed_len = file_end.saturating_sub(cursor);
        let file_bytes = &fv_bytes[cursor..file_end];

        // Check header checksum (sum of header bytes excluding state [23] and file checksum byte [17] == 0).
        let mut hsum: u8 = 0;
        for (i, &b) in fv_bytes[cursor..cursor + header_len].iter().enumerate() {
            if i == 17 || i == 23 {
                continue;
            }
            hsum = hsum.wrapping_add(b);
        }
        let header_checksum_valid = hsum == 0;

        let checksum_flag = (attributes & 0x40) != 0;
        let file_checksum_valid = if !checksum_flag {
            true
        } else if observed_len > header_len {
            let body_sum = file_bytes[header_len..]
                .iter()
                .fold(0u8, |acc, &b| acc.wrapping_add(b));
            body_sum.wrapping_add(hdr[17]) == 0
        } else {
            true
        };

        let normalized_state = if erase_polarity_one {
            !raw_state
        } else {
            raw_state
        };
        let data_valid = (normalized_state & 0x04) != 0 && (normalized_state & 0x08) == 0;

        let abs_offset = fv_base_offset + cursor;
        let logical_path = format!("{vol_logical_path}/FFS:{guid}@0x{abs_offset:x}");
        let mut ui_name: Option<String> = None;
        let mut sections = Vec::new();

        if type_code != 0xF0 && data_valid && observed_len > header_len {
            let body = &file_bytes[header_len..];
            let sectioned = (0x02..=0x0F).contains(&type_code);
            if sectioned {
                walk_section_chain(
                    state,
                    body,
                    abs_offset + header_len,
                    &logical_path,
                    &guid,
                    type_code,
                    large_file,
                    depth,
                    &mut sections,
                    &mut ui_name,
                );
            } else {
                state.record_payload(&logical_path, body);
                // K1 embedded FV probe inside RAW FFS (0x01) files.
                if type_code == 0x01 && body.len() >= 0x48 {
                    let _ = scan_volumes_in_region(
                        state,
                        body,
                        depth + 1,
                        Some(&logical_path),
                        &format!("{logical_path}/embedded"),
                        true,
                    );
                }
            }
        }

        let phase_name = ui_name.as_deref().unwrap_or(&guid);
        let phase = classify_phase(type_code, phase_name);

        // Second pass for recorded PE32/TE modules inside this FFS so their resolved UI name & phase attach cleanly.
        for mod_rec in state.executable_modules.iter_mut() {
            if mod_rec.guid == guid
                && mod_rec.logical_path.starts_with(&logical_path)
                && mod_rec.name == mod_rec.guid
            {
                if let Some(ref ui) = ui_name {
                    mod_rec.name = ui.clone();
                    mod_rec.phase = classify_phase(type_code, ui);
                }
            }
        }
        for mod_sum in state.module_summaries.iter_mut() {
            if mod_sum.guid == guid
                && mod_sum.logical_path.starts_with(&logical_path)
                && mod_sum.name == mod_sum.guid
            {
                if let Some(ref ui) = ui_name {
                    mod_sum.name = ui.clone();
                    mod_sum.phase = classify_phase(type_code, ui);
                }
            }
        }

        files.push(FfsFile {
            logical_path,
            volume_offset: fv_base_offset,
            offset: abs_offset,
            header_length: header_len,
            declared_length: declared_len,
            observed_length: observed_len,
            guid,
            type_code,
            type_name: ffs_type_name(type_code),
            attributes,
            state: raw_state,
            header_checksum_valid,
            file_checksum_valid,
            data_valid,
            ui_name,
            phase,
            sha256: sha256_hex(file_bytes),
            sections,
        });

        let next = align_up(cursor + observed_len, 8);
        if next <= cursor {
            break;
        }
        cursor = next;
    }
    files
}

#[allow(clippy::too_many_arguments)]
fn walk_section_chain(
    state: &mut ScanState,
    region: &[u8],
    region_abs_offset: usize,
    parent_logical_path: &str,
    ffs_guid: &str,
    ffs_type: u8,
    large_file: bool,
    depth: usize,
    out_sections: &mut Vec<FfsSection>,
    ui_name: &mut Option<String>,
) {
    if depth > MAX_SECTION_DEPTH {
        state.note_limitation(format!(
            "Section depth limit {MAX_SECTION_DEPTH} reached under {parent_logical_path}"
        ));
        return;
    }

    let mut cursor = 0usize;
    let mut index = 0usize;
    let mut found_any_valid_section = false;
    while cursor + 4 <= region.len() {
        let size24 = read_u24_le(region, cursor).unwrap_or(0) as usize;
        let type_code = region[cursor + 3];
        let (common_hdr_len, declared_len) = if large_file && size24 == 0x00FF_FFFF {
            if cursor + 8 > region.len() {
                break;
            }
            (8usize, read_u32_le(region, cursor + 4).unwrap_or(0) as usize)
        } else {
            (4usize, size24)
        };

        if declared_len < common_hdr_len || type_code == 0 {
            break;
        }
        let sec_end = (cursor + declared_len).min(region.len());
        let observed_len = sec_end - cursor;
        let sec_logical_path = format!("{parent_logical_path}/section[{index}]");
        index += 1;
        found_any_valid_section = true;

        let mut hdr_len = common_hdr_len;
        let mut comp_kind = CompressionKind::None;
        let mut comp_guid: Option<String> = None;

        if type_code == 0x01 && observed_len >= common_hdr_len + 5 {
            let ctype = region[cursor + common_hdr_len + 4];
            hdr_len += 5;
            let payload_start = cursor + hdr_len;
            let raw_payload = &region[payload_start.min(sec_end)..sec_end];
            let declared_uncompressed_len = read_u32_le(region, cursor + common_hdr_len).unwrap_or(0);
            let lzma_declared_size = read_u64_le(raw_payload, 5);
            let looks_like_lzma_alone = raw_payload.len() >= 14
                && raw_payload[0] == 0x5D
                && (lzma_declared_size == Some(u64::MAX)
                    || declared_uncompressed_len == 0
                    || lzma_declared_size == Some(declared_uncompressed_len as u64));
            comp_kind = match ctype {
                0 => CompressionKind::None,
                1 => CompressionKind::EfiStandard,
                2 if looks_like_lzma_alone => CompressionKind::LzmaCustom,
                _ => CompressionKind::Unknown,
            };
        } else if type_code == 0x02 && observed_len >= common_hdr_len + 20 {
            let fields = cursor + common_hdr_len;
            let guid = format_guid_le(&region[fields..fields + 16]);
            let data_offset = read_u16_le(region, fields + 16).unwrap_or(0) as usize;
            let kind = guid
                .as_deref()
                .map(compression_kind_for_guid)
                .unwrap_or(CompressionKind::UnknownGuid);
            comp_kind = kind;
            comp_guid = guid;
            if data_offset >= common_hdr_len + 20 && data_offset <= observed_len {
                hdr_len = data_offset;
            } else {
                hdr_len = common_hdr_len + 20;
            }
        } else if type_code == 0x14 && observed_len >= common_hdr_len + 2 {
            hdr_len += 2;
        } else if type_code == 0x18 && observed_len >= common_hdr_len + 16 {
            hdr_len += 16;
        }

        let payload = if hdr_len <= observed_len {
            &region[cursor + hdr_len..sec_end]
        } else {
            &[]
        };

        let mut sub_volumes = Vec::new();
        let mut decompressed_length = None;
        let mut decode_error = None;

        if type_code == 0x15 {
            if let Some(name) = decode_utf16_le_z(payload) {
                if ui_name.is_none() {
                    *ui_name = Some(name);
                }
            }
        } else if type_code == 0x17 {
            sub_volumes = scan_volumes_in_region(
                state,
                payload,
                depth + 1,
                Some(&sec_logical_path),
                &sec_logical_path,
                false,
            );
        } else if type_code == 0x10 || type_code == 0x12 {
            state.record_payload(&sec_logical_path, payload);
            if let Some((container, machine, subsystem)) = executable_summary_info(payload) {
                let name = ui_name
                    .clone()
                    .unwrap_or_else(|| ffs_guid.to_string());
                let phase = classify_phase(ffs_type, &name);
                let sha = sha256_hex(payload);
                state.module_summaries.push(ExecutableModuleSummary {
                    guid: ffs_guid.to_string(),
                    name: name.clone(),
                    phase,
                    ffs_type: ffs_type_name(ffs_type),
                    container,
                    machine,
                    subsystem,
                    code_bytes: payload.len(),
                    logical_path: sec_logical_path.clone(),
                    sha256: sha,
                });
                state.executable_modules.push(DecodedImageModule {
                    guid: ffs_guid.to_string(),
                    name,
                    phase,
                    ffs_type: ffs_type_name(ffs_type),
                    section_type: type_code,
                    logical_path: sec_logical_path.clone(),
                    bytes: payload.to_vec(),
                });
            }
        } else if (type_code == 0x01 || type_code == 0x02)
            && matches!(
                comp_kind,
                CompressionKind::None | CompressionKind::Crc32Guided
            )
        {
            walk_section_chain(
                state,
                payload,
                region_abs_offset + cursor + hdr_len,
                &sec_logical_path,
                ffs_guid,
                ffs_type,
                false,
                depth + 1,
                out_sections,
                ui_name,
            );
        } else if (type_code == 0x01 || type_code == 0x02)
            && matches!(
                comp_kind,
                CompressionKind::LzmaCustom
                    | CompressionKind::LzmaF86
                    | CompressionKind::AmdZlib
                    | CompressionKind::EfiStandard
                    | CompressionKind::Tiano
            )
        {
            match decompress_section(comp_kind, payload) {
                Ok(decoded) => {
                    decompressed_length = Some(decoded.len());
                    let dec_path = format!("{sec_logical_path}/decoded");
                    state.record_payload(&dec_path, &decoded);
                    if decoded.len() >= 0x48
                        && decoded.get(0x28..0x2C) == Some(FV_SIGNATURE.as_slice())
                        && validate_fv_header_at(&decoded, 0).is_some()
                    {
                        sub_volumes = scan_volumes_in_region(
                            state,
                            &decoded,
                            depth + 1,
                            Some(&sec_logical_path),
                            &dec_path,
                            true,
                        );
                    } else {
                        let before = out_sections.len();
                        walk_section_chain(
                            state,
                            &decoded,
                            0,
                            &dec_path,
                            ffs_guid,
                            ffs_type,
                            false,
                            depth + 1,
                            out_sections,
                            ui_name,
                        );
                        if out_sections.len() == before {
                            sub_volumes = scan_volumes_in_region(
                                state,
                                &decoded,
                                depth + 1,
                                Some(&sec_logical_path),
                                &dec_path,
                                false,
                            );
                        }
                    }
                }
                Err(err) => {
                    decode_error = Some(err.clone());
                    state.note_limitation(format!("{sec_logical_path}: {err}"));
                }
            }
        } else if type_code == 0x01 || type_code == 0x02 {
            state.note_limitation(format!(
                "Unsupported compression {:?} in {}",
                comp_kind, sec_logical_path
            ));
        } else if !payload.is_empty() {
            state.record_payload(&sec_logical_path, payload);
        }

        out_sections.push(FfsSection {
            logical_path: sec_logical_path,
            offset: region_abs_offset + cursor,
            header_length: hdr_len,
            declared_length: declared_len,
            observed_length: observed_len,
            type_code,
            type_name: section_type_name(type_code),
            compression: comp_kind,
            compression_guid: comp_guid,
            decompressed_length,
            decode_error,
            sha256: sha256_hex(payload),
            sub_volumes,
        });

        let next = align_up(sec_end, 4);
        if next <= cursor {
            break;
        }
        cursor = next;
    }

    // K1 fallback: if a file flagged as sectioned contains zero valid sections but embeds `_FVH`, probe it.
    if !found_any_valid_section && region.len() >= 0x48 {
        let _ = scan_volumes_in_region(
            state,
            region,
            depth + 1,
            Some(parent_logical_path),
            &format!("{parent_logical_path}/embedded"),
            true,
        );
    }
}

fn decode_utf16_le_z(bytes: &[u8]) -> Option<String> {
    let limit = bytes.len().min(1024) & !1;
    let mut units = Vec::new();
    for off in (0..limit).step_by(2) {
        let u = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        if u == 0 {
            if units.is_empty() {
                return None;
            }
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(u);
    }
    None
}

#[allow(dead_code)]
fn _dedup_names(modules: Vec<ExecutableModuleSummary>) -> Vec<ExecutableModuleSummary> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for m in &modules {
        *counts.entry(m.name.clone()).or_insert(0) += 1;
    }
    modules
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn build_fv(files: &[Vec<u8>]) -> Vec<u8> {
        let body_len: usize = files.iter().map(|f| align_up(f.len(), 8)).sum::<usize>() + 64;
        let block_size = 0x1000usize;
        let total_len = align_up(0x48 + body_len, block_size);
        let num_blocks = (total_len / block_size) as u32;
        let mut buf = vec![0xFFu8; total_len];
        // FFS2 GUID: 8c8ce578-8a3d-4f1c-9935-896185c32dd3
        buf[0x10..0x20].copy_from_slice(&[
            0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3,
            0x2d, 0xd3,
        ]);
        buf[0x20..0x28].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[0x28..0x2C].copy_from_slice(FV_SIGNATURE);
        buf[0x2C..0x30].copy_from_slice(&0x0000_0800u32.to_le_bytes()); // ERASE_POLARITY = 1
        buf[0x30..0x32].copy_from_slice(&0x0048u16.to_le_bytes());
        buf[0x37] = 2; // Revision 2
        buf[0x38..0x3C].copy_from_slice(&num_blocks.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&(block_size as u32).to_le_bytes());
        buf[0x40..0x48].fill(0);
        // Header checksum at 0x32
        buf[0x32] = 0;
        buf[0x33] = 0;
        let mut sum: u16 = 0;
        for off in (0..0x48).step_by(2) {
            sum = sum.wrapping_add(read_u16_le(&buf, off).unwrap());
        }
        let csum = 0u16.wrapping_sub(sum);
        buf[0x32..0x34].copy_from_slice(&csum.to_le_bytes());

        let mut cursor = 0x48usize;
        for f in files {
            buf[cursor..cursor + f.len()].copy_from_slice(f);
            cursor = align_up(cursor + f.len(), 8);
        }
        buf
    }

    pub(crate) fn build_ffs_file(guid: [u8; 16], ffs_type: u8, body: &[u8]) -> Vec<u8> {
        let total = 24 + body.len();
        let mut out = vec![0u8; total];
        out[0..16].copy_from_slice(&guid);
        out[18] = ffs_type;
        out[19] = 0;
        out[20] = (total & 0xFF) as u8;
        out[21] = ((total >> 8) & 0xFF) as u8;
        out[22] = ((total >> 16) & 0xFF) as u8;
        out[23] = 0xF8; // active-low EFI_FILE_DATA_VALID (bit 2 = 0 => !0xF8 & 0x04 != 0)
        out[24..].copy_from_slice(body);
        let hsum: u8 = out[..24]
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != 17 && i != 23)
            .fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
        out[16] = 0u8.wrapping_sub(hsum);
        out
    }

    pub(crate) fn build_section(type_code: u8, hdr_extra: &[u8], payload: &[u8]) -> Vec<u8> {
        let total = 4 + hdr_extra.len() + payload.len();
        let mut out = Vec::with_capacity(align_up(total, 4));
        out.push((total & 0xFF) as u8);
        out.push(((total >> 8) & 0xFF) as u8);
        out.push(((total >> 16) & 0xFF) as u8);
        out.push(type_code);
        out.extend_from_slice(hdr_extra);
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn formats_mixed_endian_guid() {
        let bytes = [
            0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3,
            0x2d, 0xd3,
        ];
        assert_eq!(format_guid_le(&bytes).as_deref(), Some(FFS2_GUID));
    }

    #[test]
    fn amd_zlib_section_peels_0x100_header() {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;
        let inner = build_section(0x19, &[], b"hello-amd-pei");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&inner).unwrap();
        let compressed = enc.finish().unwrap();

        let mut payload = vec![0u8; 0x100];
        payload[0x14..0x18].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);

        let decoded = decompress_section(CompressionKind::AmdZlib, &payload).unwrap();
        assert_eq!(decoded, inner);
    }

    #[test]
    fn scans_fv_ffs_ui_and_k1_embedded_fv() {
        // Inner FV embedded in RAW FFS (K1 case)
        let ui_sec = build_section(0x15, &[], &[b'T', 0, b'e', 0, b's', 0, b't', 0, 0, 0]);
        let drv_ffs = build_ffs_file([0x11; 16], 0x07, &ui_sec);
        let inner_fv = build_fv(&[drv_ffs]);
        let mut raw_body = vec![0xAAu8; 0x18];
        raw_body.extend_from_slice(&inner_fv);
        let raw_ffs = build_ffs_file([0x22; 16], 0x01, &raw_body);
        let outer_fv = build_fv(&[raw_ffs]);

        let scan = scan_firmware(&outer_fv);
        assert_eq!(scan.volumes.len(), 2, "expected outer + K1 embedded FV");
        assert_eq!(scan.volumes[1].depth, 1);
        assert_eq!(scan.volumes[1].files[0].ui_name.as_deref(), Some("Test"));
    }

    #[test]
    fn tiano_and_efi_standard_decompress() {
        // Tiano (pbit=5) stream generated by uefi_firmware.efi_compressor.TianoCompress.
        let payload = [
            0x27, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x42, 0x72, 0x89,
            0x6b, 0x78, 0x19, 0xf7, 0x03, 0xe2, 0x90, 0x71, 0x56, 0xab, 0x02, 0x0a, 0x09,
            0x38, 0x2f, 0xe9, 0x1c, 0x02, 0xbb, 0x4c, 0xd0, 0xd6, 0xd6, 0xe9, 0x8c, 0x83,
            0x1c, 0xed, 0x02, 0xde, 0x36, 0xfc, 0x00, 0x00,
        ];
        let out = decompress_section(CompressionKind::EfiStandard, &payload).unwrap();
        assert_eq!(out, b"hello RSLEIGH tiano test!".repeat(8));
    }

    #[test]
    fn legacy_lzma_compression_section_decompresses_ctype2() {
        let inner_ui = build_section(0x15, &[], &[b'A', 0, b'M', 0, b'I', 0, 0, 0]);
        let inner_drv = build_ffs_file([0x44; 16], 0x07, &inner_ui);
        let inner_fv = build_fv(&[inner_drv]);

        let mut compressed = Vec::new();
        lzma_rs::lzma_compress(&mut std::io::Cursor::new(&inner_fv), &mut compressed).unwrap();

        let mut hdr_extra = Vec::new();
        hdr_extra.extend_from_slice(&(inner_fv.len() as u32).to_le_bytes());
        hdr_extra.push(2); // AMI Aptio legacy LZMA encoding
        let comp_section = build_section(0x01, &hdr_extra, &compressed);
        let ffs = build_ffs_file([0x55; 16], 0x02, &comp_section);
        let fv = build_fv(&[ffs]);

        let scan = scan_firmware(&fv);
        assert_eq!(scan.volumes.len(), 2, "legacy LZMA section should expose inner FV");
        assert_eq!(scan.volumes[1].files.len(), 1);
        assert_eq!(scan.volumes[1].files[0].ui_name.as_deref(), Some("AMI"));
        assert!(!scan.limitations.iter().any(|l| l.contains("Unsupported compression")));
    }

    #[test]
    fn fv_rev1_ffs1_scans_files() {
        let body = build_section(0x19, &[], b"aptio4");
        let ffs = build_ffs_file([0x33; 16], 0x02, &body);
        let mut fv = build_fv(&[ffs]);
        // Switch to volume revision 1 + FFS1 GUID and recompute header checksum.
        fv[0x10..0x20].copy_from_slice(&[
            0xd9, 0x54, 0x93, 0x7a, 0x68, 0x04, 0x4a, 0x44, 0x81, 0xce, 0x0b, 0xf6, 0x17,
            0xd8, 0x90, 0xdf,
        ]);
        fv[0x37] = 1;
        let mut sum: u16 = 0;
        for off in (0..0x48).step_by(2) {
            sum = sum.wrapping_add(read_u16_le(&fv, off).unwrap());
        }
        let csum = 0u16.wrapping_sub(sum);
        fv[0x32..0x34].copy_from_slice(&csum.to_le_bytes());
        let scan = scan_firmware(&fv);
        assert_eq!(scan.volumes.len(), 1);
        assert_eq!(scan.volumes[0].revision, 1);
        assert_eq!(scan.volumes[0].files.len(), 1);
    }

    #[test]
    fn x86_bcj_filter_round_trip() {
        // Craft a minimal CALL rel32 (+0x10 at offset 0 -> dst 0x15) encoded by BCJ filter
        // Inverse of E8 0F 00 00 00 (post-filter -> pre-filter) swaps abs<->rel
        let mut buf = [0xE8, 0x15, 0x00, 0x00, 0x00, 0x90, 0x90];
        undo_uefi_x86_branch_filter(&mut buf);
        assert_eq!(&buf[0..5], &[0xE8, 0x10, 0x00, 0x00, 0x00]);
    }
}
