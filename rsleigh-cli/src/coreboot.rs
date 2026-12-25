//! Coreboot FMAP and CBFS image inspection.
//!
//! This module parses the coreboot flash map (`__FMAP__`) and CBFS
//! (`CBRO` master header / `LARCHIVE` entries) containers. It is format-based
//! and independent of a particular board or SoC.

use serde::Serialize;
use sha2::{Digest, Sha256};

const FMAP_SIGNATURE: &[u8; 8] = b"__FMAP__";
const FMAP_STRLEN: usize = 32;
const FMAP_HEADER_LEN: usize = 56;
const FMAP_AREA_LEN: usize = 42;

const CBFS_FILE_MAGIC: &[u8; 8] = b"LARCHIVE";
const CBFS_FILE_HEADER_LEN: usize = 24;
const CBFS_HEADER_LEN: usize = 32;
/// CBFS master header magic is stored big-endian by cbfstool (`htonl`).
const CBFS_HEADER_MAGIC_BE: &[u8; 4] = &0x4F524243u32.to_be_bytes();
/// Accept the little-endian spelling seen in some tools/older images too.
const CBFS_HEADER_MAGIC_LE: &[u8; 4] = &0x4F524243u32.to_le_bytes();
const CBFS_ALIGNMENT: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct FmapArea {
    pub index: usize,
    pub name: String,
    pub offset: u32,
    pub size: u32,
    pub flags: u16,
    pub flag_names: Vec<String>,
    pub end_offset: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FmapReport {
    pub offset: usize,
    pub version_major: u8,
    pub version_minor: u8,
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub area_count: usize,
    pub areas: Vec<FmapArea>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CbfsAttr {
    pub tag: String,
    pub raw_tag: u32,
    pub len: u32,
    pub compression: Option<String>,
    pub compression_id: Option<u32>,
    pub decompressed_size: Option<u32>,
    pub hash_algorithm: Option<String>,
    pub hash: Option<String>,
    pub alignment: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CbfsFile {
    pub index: usize,
    pub offset: usize,
    pub name: String,
    pub file_type: u32,
    pub type_name: String,
    pub len: u32,
    pub data_offset: usize,
    pub data_end: usize,
    pub attributes_offset: u32,
    pub attributes: Vec<CbfsAttr>,
    pub attributes_valid: bool,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CbfsHeaderReport {
    pub offset: usize,
    pub magic: String,
    pub version: u32,
    pub romsize: u32,
    pub bootblocksize: u32,
    pub align: u32,
    pub header_offset: u32,
    pub architecture: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct CbfsReport {
    pub header: Option<CbfsHeaderReport>,
    pub header_source: Option<String>,
    pub alignment: usize,
    pub file_count: usize,
    pub files: Vec<CbfsFile>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorebootReport {
    pub fmap: Option<FmapReport>,
    pub cbfs: Option<CbfsReport>,
    pub limitations: Vec<String>,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

/// CBFS v2 serialized fields (`len`, `type`, `attributes_offset`, `offset`,
/// attribute tags/values and the CBFS master header) are stored big-endian.
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn fmap_flag_names(flags: u16) -> Vec<String> {
    let mut names = Vec::new();
    if flags & 0x1 != 0 {
        names.push("static".to_string());
    }
    if flags & 0x2 != 0 {
        names.push("compressed".to_string());
    }
    if flags & 0x4 != 0 {
        names.push("read-only".to_string());
    }
    if flags & 0x8 != 0 {
        names.push("preserve".to_string());
    }
    names
}

/// Parse an FMAP at a known offset. Returns `None` if the signature or
/// header bounds are invalid.
pub fn parse_fmap_at(data: &[u8], offset: usize) -> Option<FmapReport> {
    if data.get(offset..offset + 8)? != FMAP_SIGNATURE {
        return None;
    }
    if offset + FMAP_HEADER_LEN > data.len() {
        return None;
    }
    let version_major = data[offset + 8];
    let version_minor = data[offset + 9];
    let base = read_u64_le(data, offset + 10)?;
    let size = read_u32_le(data, offset + 18)?;
    let name = cstr(&data[offset + 22..offset + 22 + FMAP_STRLEN]);
    let nareas = read_u16_le(data, offset + 54)? as usize;
    if nareas > 512 {
        return None;
    }
    let areas_end = offset
        .checked_add(FMAP_HEADER_LEN)?
        .checked_add(nareas.checked_mul(FMAP_AREA_LEN)?)?;
    if areas_end > data.len() {
        return None;
    }
    let mut areas = Vec::with_capacity(nareas);
    for index in 0..nareas {
        let a = offset + FMAP_HEADER_LEN + index * FMAP_AREA_LEN;
        let area_offset = read_u32_le(data, a)?;
        let area_size = read_u32_le(data, a + 4)?;
        let area_name = cstr(&data[a + 8..a + 8 + FMAP_STRLEN]);
        let flags = read_u16_le(data, a + 40)?;
        areas.push(FmapArea {
            index,
            name: area_name,
            offset: area_offset,
            size: area_size,
            flags,
            flag_names: fmap_flag_names(flags),
            end_offset: area_offset as u64 + area_size as u64,
        });
    }
    Some(FmapReport {
        offset,
        version_major,
        version_minor,
        base,
        size,
        name,
        area_count: nareas,
        areas,
    })
}

/// Locate and parse the first FMAP in `data` (preferring offset 0).
pub fn find_fmap(data: &[u8]) -> Option<FmapReport> {
    if let Some(f) = parse_fmap_at(data, 0) {
        return Some(f);
    }
    // Scan aligned and unaligned positions; FMAP is normally 8-byte aligned.
    let mut pos = 0usize;
    while pos + FMAP_HEADER_LEN <= data.len() {
        if &data[pos..pos + 8] == FMAP_SIGNATURE {
            if let Some(f) = parse_fmap_at(data, pos) {
                // Sanity: at least one valid area or matching image size.
                if !f.areas.is_empty() || f.size as usize == data.len() {
                    return Some(f);
                }
            }
        }
        pos += 8;
    }
    None
}

fn cbfs_type_name(t: u32) -> String {
    let name = match t {
        0x0000_0000 => "deleted",
        0x0000_0001 => "bootblock",
        0x0000_0002 => "cbfs header",
        0xffff_ffff => "null",
        0x10 => "stage",
        0x20 => "simple elf",
        0x21 => "fit",
        0x22 => "fmap",
        0x30 => "optionrom",
        0x40 => "bootsplash",
        0x50 => "raw",
        0x51 => "vsa",
        0x52 => "mbi",
        0x53 => "microcode",
        0x60 => "fsp",
        0x61 => "mrc",
        0x62 => "mma",
        0x63 => "efi",
        0x70 => "struct",
        0xaa => "cmos_default",
        0xab => "spd",
        0xac => "mrc_cache",
        0x1aa => "cmos_layout",
        _ => "",
    };
    if name.is_empty() {
        format!("0x{t:x}")
    } else {
        name.to_string()
    }
}

fn parse_cbfs_header_at(data: &[u8], off: usize) -> Option<CbfsHeaderReport> {
    if off + CBFS_HEADER_LEN > data.len() {
        return None;
    }
    let magic_bytes = &data[off..off + 4];
    let magic_ok = magic_bytes == CBFS_HEADER_MAGIC_BE || magic_bytes == CBFS_HEADER_MAGIC_LE;
    if !magic_ok {
        return None;
    }
    let be = magic_bytes == CBFS_HEADER_MAGIC_BE;
    let u32_at = |rel: usize| -> u32 {
        let b: [u8; 4] = data[off + rel..off + rel + 4].try_into().ok().unwrap();
        if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let version = u32_at(4);
    // Accept known versions (0x31313131/0x31313132) or plausible packed versions.
    let version_ok = matches!(version, 0x3131_3131 | 0x3131_3132)
        || ((version >> 16) & 0xFFFF) == 0
        || version != 0;
    if !version_ok {
        return None;
    }
    let romsize = u32_at(8);
    let bootblocksize = u32_at(12);
    let align = u32_at(16);
    let header_offset = u32_at(20);
    let architecture = u32_at(24);
    let pad0 = u32_at(28);
    if align != 64 && align != 0 {
        return None;
    }
    if align == 0 && pad0 == 0 && romsize == 0 && header_offset == 0 {
        return None;
    }
    Some(CbfsHeaderReport {
        offset: off,
        magic: "CBRO".to_string(),
        version,
        romsize,
        bootblocksize,
        align,
        header_offset,
        architecture,
    })
}

/// Find the CBFS master header using the coreboot convention (signed relative
/// pointer in the last 4 bytes of the image), then by signature scan.
fn find_cbfs_header(data: &[u8]) -> (Option<CbfsHeaderReport>, Option<String>) {
    if data.len() >= 4 {
        let rel = read_u32_le(data, data.len() - 4).unwrap_or(0);
        // The last word is a signed relative offset from the end of the image.
        let rel_signed = rel as i32 as i64;
        if rel != 0 && rel != 0xffff_ffff {
            for candidate in [
                data.len() as i64 - rel_signed,
                data.len() as i64 + rel_signed,
                data.len() as i64 - rel as i64,
                rel as i64,
            ] {
                if candidate >= 0 && (candidate as usize) + CBFS_HEADER_LEN <= data.len() {
                    if let Some(h) = parse_cbfs_header_at(data, candidate as usize) {
                        return (Some(h), Some("end-relative".to_string()));
                    }
                }
            }
        }
    }
    // Scan for the 4-byte magic in both byte orders.
    let mut pos = 0usize;
    while pos + CBFS_HEADER_LEN <= data.len() {
        if &data[pos..pos + 4] == CBFS_HEADER_MAGIC_BE
            || &data[pos..pos + 4] == CBFS_HEADER_MAGIC_LE
        {
            if let Some(h) = parse_cbfs_header_at(data, pos) {
                return (Some(h), Some("signature-scan".to_string()));
            }
        }
        pos += 4;
    }
    (None, None)
}

fn align_up(v: usize, align: usize) -> usize {
    if align <= 1 {
        v
    } else {
        (v + align - 1) / align * align
    }
}

fn parse_attributes(data: &[u8], file_off: usize, attr_off: u32, data_offset: usize) -> (Vec<CbfsAttr>, bool) {
    let mut out = Vec::new();
    if attr_off == 0 {
        return (out, true);
    }
    let start = file_off.saturating_add(attr_off as usize);
    // Attributes live between the entry header/name and the start of file data.
    let region_end = data_offset.min(data.len()).max(start);
    let mut p = start;
    let mut valid = true;
    let mut guard = 0usize;
    while p + 8 <= region_end && guard < 64 {
        guard += 1;
        let tag = read_u32_be(data, p).unwrap_or(0);
        let len = read_u32_be(data, p + 4).unwrap_or(0) as usize;
        if tag == 0 || tag == 0xffff_ffff {
            break;
        }
        if len < 8 || p + len > region_end {
            valid = false;
            break;
        }
        let tag_name = match tag {
            0x4243_5a4c => "compression",
            0x6873_6148 => "hash",
            0x4243_5350 => "position",
            0x4243_4c41 => "alignment",
            0x3249_4242 => "ibb",
            _ => "",
        }
        .to_string();
        let tag_name = if tag_name.is_empty() {
            format!("0x{tag:08x}")
        } else {
            tag_name
        };
        let mut attr = CbfsAttr {
            tag: tag_name,
            raw_tag: tag,
            len: len as u32,
            compression: None,
            compression_id: None,
            decompressed_size: None,
            hash_algorithm: None,
            hash: None,
            alignment: None,
        };
        match tag {
            0x4243_5a4c if len >= 16 => {
                let cid = read_u32_be(data, p + 8).unwrap_or(0);
                let dsize = read_u32_be(data, p + 12).unwrap_or(0);
                attr.compression_id = Some(cid);
                attr.decompressed_size = Some(dsize);
                attr.compression = Some(
                    match cid {
                        0 => "none",
                        1 => "lzma",
                        2 => "lz4",
                        _ => "unknown",
                    }
                    .to_string(),
                );
            }
            0x6873_6148 if len >= 12 => {
                // struct cbfs_file_attr_hash { tag, len, hash_type; hash_data[] }
                // VB2 hash ids: 0=invalid, 1=sha1, 2=sha256, 3=sha512.
                let algo = read_u32_be(data, p + 8).unwrap_or(0);
                attr.hash_algorithm = Some(
                    match algo {
                        0 => "invalid",
                        1 => "sha1",
                        2 => "sha256",
                        3 => "sha512",
                        _ => "unknown",
                    }
                    .to_string(),
                );
                let hlen = (len - 12).min(64);
                let hash_bytes = &data[p + 12..p + 12 + hlen];
                attr.hash = Some(
                    hash_bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                );
            }
            0x4243_4c41 if len >= 12 => {
                attr.alignment = read_u32_be(data, p + 8);
            }
            _ => {}
        }
        out.push(attr);
        p += len;
    }
    (out, valid)
}

/// Parse CBFS files. If `header` is present, search after the header offset;
/// otherwise scan the whole image for `LARCHIVE` entries.
pub fn parse_cbfs(data: &[u8], header: Option<CbfsHeaderReport>) -> CbfsReport {
    let mut warnings = Vec::new();
    let align = header
        .as_ref()
        .map(|h| h.align as usize)
        .filter(|&a| a >= 4 && a <= 4096)
        .unwrap_or(CBFS_ALIGNMENT);
    let start = header
        .as_ref()
        .map(|h| h.header_offset as usize)
        .unwrap_or(0);
    let mut files = Vec::new();

    let mut scan_pos = start.min(data.len());
    let mut guard = 0usize;
    while scan_pos + CBFS_FILE_HEADER_LEN <= data.len() && guard < 200_000 {
        guard += 1;
        // Find next LARCHIVE magic at or after scan_pos.
        let Some(rel) = data[scan_pos..]
            .windows(CBFS_FILE_MAGIC.len())
            .position(|w| w == CBFS_FILE_MAGIC)
        else {
            break;
        };
        let off = scan_pos + rel;
        let len = read_u32_be(data, off + 8).unwrap_or(0);
        let file_type = read_u32_be(data, off + 12).unwrap_or(0);
        let attr_off = read_u32_be(data, off + 16).unwrap_or(0);
        let data_off = read_u32_be(data, off + 20).unwrap_or(0);

        // Name starts at header end and ends at NUL before data/attributes.
        let name_start = off + CBFS_FILE_HEADER_LEN;
        let max_name_end = data.len().min(
            off + (if data_off as usize >= CBFS_FILE_HEADER_LEN {
                data_off as usize
            } else {
                512
            }),
        );
        let name_end = if name_start <= max_name_end {
            data[name_start..max_name_end]
                .iter()
                .position(|&b| b == 0)
                .map(|p| name_start + p)
                .unwrap_or(max_name_end)
        } else {
            name_start
        };
        let name = cstr(data.get(name_start..name_end).unwrap_or(&[]));
        let data_offset = if data_off as usize >= CBFS_FILE_HEADER_LEN {
            off + data_off as usize
        } else {
            align_up(name_end.saturating_sub(off) + 1, align)
                .saturating_add(off)
        };
        let data_end = data_offset.saturating_add(len as usize);
        if data_offset > data.len() || data_end > data.len() {
            warnings.push(format!(
                "CBFS entry at 0x{off:x} ({name}) has out-of-bounds data range 0x{data_offset:x}+0x{len:x}"
            ));
            scan_pos = off + CBFS_FILE_MAGIC.len();
            continue;
        }
        let attributes = if attr_off != 0 {
            parse_attributes(data, off, attr_off, data_offset)
        } else {
            (Vec::new(), true)
        };
        // Validate optional hash attributes against the stored payload.
        let mut checksum_valid = true;
        for a in &attributes.0 {
            if a.raw_tag == 0x6873_6148 {
                if let (Some(algo), Some(stored)) = (&a.hash_algorithm, &a.hash) {
                    let payload = &data[data_offset..data_end];
                    let computed = match algo.as_str() {
                        "sha256" => Some(sha256_hex(payload)),
                        "sha1" => {
                            // SHA-1 is not used by our report; skip validation.
                            None
                        }
                        _ => None,
                    };
                    if let Some(c) = computed {
                        if c != *stored {
                            checksum_valid = false;
                        }
                    }
                }
            }
        }
        let type_name = cbfs_type_name(file_type);
        files.push(CbfsFile {
            index: files.len(),
            offset: off,
            name: name.clone(),
            file_type,
            type_name,
            len,
            data_offset,
            data_end,
            attributes_offset: attr_off,
            attributes: attributes.0,
            attributes_valid: attributes.1,
            checksum_valid,
        });

        // Advance to the next aligned entry after the file data.
        let mut next = align_up(data_end, align);
        if next <= scan_pos || next <= off {
            next = off + CBFS_FILE_MAGIC.len();
        }
        scan_pos = next;
    }

    if header.is_none() && files.is_empty() {
        warnings.push("No CBFS master header or LARCHIVE entries detected".to_string());
    }
    CbfsReport {
        header,
        header_source: None,
        alignment: align,
        file_count: files.len(),
        files,
        warnings,
    }
}

/// Scan an image for coreboot FMAP and CBFS structures.
pub fn inspect_coreboot(data: &[u8]) -> CorebootReport {
    let mut limitations = Vec::new();
    let fmap = find_fmap(data);
    if fmap.is_none() {
        limitations.push("No FMAP (__FMAP__) header detected.".to_string());
    }
    let (header, header_source) = find_cbfs_header(data);
    if header.is_none() {
        limitations.push("No CBFS (CBRO/LARCHIVE) master header detected.".to_string());
    }
    let mut cbfs = parse_cbfs(data, header.clone());
    cbfs.header_source = header_source;
    if cbfs.files.is_empty() && header.is_some() {
        limitations.push("CBFS master header present but no LARCHIVE entries were decoded.".to_string());
    }
    CorebootReport {
        fmap,
        cbfs: if cbfs.files.is_empty() && cbfs.header.is_none() {
            None
        } else {
            Some(cbfs)
        },
        limitations,
    }
}

pub fn report_has_any(report: &CorebootReport) -> bool {
    report.fmap.is_some()
        || report
            .cbfs
            .as_ref()
            .is_some_and(|c| c.header.is_some() || !c.files.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_string(buf: &mut Vec<u8>, s: &str, len: usize) {
        let mut b = s.as_bytes().to_vec();
        b.resize(len, 0);
        buf.extend_from_slice(&b);
    }

    fn build_fmap() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(FMAP_SIGNATURE);
        b.push(1);
        b.push(1);
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&0x1000u32.to_le_bytes());
        push_string(&mut b, "TEST", FMAP_STRLEN);
        b.extend_from_slice(&2u16.to_le_bytes());
        // area 0
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x100u32.to_le_bytes());
        push_string(&mut b, "BOOTBLOCK", FMAP_STRLEN);
        b.extend_from_slice(&1u16.to_le_bytes());
        // area 1
        b.extend_from_slice(&0x100u32.to_le_bytes());
        b.extend_from_slice(&0x800u32.to_le_bytes());
        push_string(&mut b, "COREBOOT", FMAP_STRLEN);
        b.extend_from_slice(&5u16.to_le_bytes());
        b
    }

    #[test]
    fn parses_fmap_header_and_areas() {
        let b = build_fmap();
        let f = parse_fmap_at(&b, 0).expect("fmap");
        assert_eq!(f.version_major, 1);
        assert_eq!(f.size, 0x1000);
        assert_eq!(f.name, "TEST");
        assert_eq!(f.area_count, 2);
        assert_eq!(f.areas[0].name, "BOOTBLOCK");
        assert_eq!(f.areas[0].flags, 1);
        assert_eq!(f.areas[0].flag_names, vec!["static"]);
        assert_eq!(f.areas[1].offset, 0x100);
        assert_eq!(f.areas[1].size, 0x800);
        assert_eq!(f.areas[1].end_offset, 0x900);
    }

    #[test]
    fn parses_cbfs_files_and_attributes() {
        let payload = b"hello-coreboot";
        let mut attr = Vec::new();
        // CBFS v2 fields are big-endian.
        attr.extend_from_slice(&0x4243_5a4cu32.to_be_bytes());
        attr.extend_from_slice(&16u32.to_be_bytes());
        attr.extend_from_slice(&0u32.to_be_bytes()); // no compression
        attr.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        // Entry with explicit data offset after header(24)+name+attr at 64.
        let mut entry = Vec::new();
        entry.extend_from_slice(CBFS_FILE_MAGIC);
        entry.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        entry.extend_from_slice(&0x50u32.to_be_bytes());
        entry.extend_from_slice(&64u32.to_be_bytes());
        entry.extend_from_slice(&96u32.to_be_bytes());
        entry.extend_from_slice(b"rawfile\0");
        while entry.len() < 64 {
            entry.push(0);
        }
        entry.extend_from_slice(&attr);
        while entry.len() < 96 {
            entry.push(0);
        }
        entry.extend_from_slice(payload);
        let mut image = vec![0u8; 64];
        image.extend_from_slice(&entry);
        let report = inspect_coreboot(&image);
        let cbfs = report.cbfs.expect("cbfs");
        assert_eq!(cbfs.file_count, 1);
        assert_eq!(cbfs.files[0].name, "rawfile");
        assert_eq!(cbfs.files[0].type_name, "raw");
        assert_eq!(cbfs.files[0].len, payload.len() as u32);
        assert_eq!(cbfs.files[0].attributes[0].compression.as_deref(), Some("none"));
        assert_eq!(cbfs.files[0].attributes[0].decompressed_size, Some(payload.len() as u32));
    }

    #[test]
    fn walks_cbfs_after_master_header() {
        // Mimic a cbfstool-built image: [0x200] cbfs master header entry,
        // [0x240] first real file (64-byte alignment).
        let payload = b"stage-bytes";
        let mut image = vec![0u8; 0x400];
        // master header entry @ 0x200: type 0x02, data_offset 0x38
        let base = 0x200usize;
        image[base..base + 8].copy_from_slice(CBFS_FILE_MAGIC);
        image[base + 8..base + 12].copy_from_slice(&32u32.to_be_bytes());
        image[base + 12..base + 16].copy_from_slice(&0x02u32.to_be_bytes());
        image[base + 16..base + 20].copy_from_slice(&0u32.to_be_bytes());
        image[base + 20..base + 24].copy_from_slice(&0x38u32.to_be_bytes());
        let name = b"cbfs master header";
        image[base + 24..base + 24 + name.len()].copy_from_slice(name);
        // master header @ 0x238
        let h = 0x238usize;
        image[h..h + 4].copy_from_slice(&0x4F524243u32.to_be_bytes());
        image[h + 4..h + 8].copy_from_slice(&0x31313132u32.to_be_bytes());
        image[h + 8..h + 12].copy_from_slice(&0x400u32.to_be_bytes());
        image[h + 12..h + 16].copy_from_slice(&4u32.to_be_bytes());
        image[h + 16..h + 20].copy_from_slice(&64u32.to_be_bytes());
        image[h + 20..h + 24].copy_from_slice(&0x200u32.to_be_bytes());
        image[h + 24..h + 28].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        // real file entry @ 0x280, 64-byte aligned
        let e = 0x280usize;
        image[e..e + 8].copy_from_slice(CBFS_FILE_MAGIC);
        image[e + 8..e + 12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        image[e + 12..e + 16].copy_from_slice(&0x20u32.to_be_bytes());
        image[e + 16..e + 20].copy_from_slice(&0u32.to_be_bytes());
        image[e + 20..e + 24].copy_from_slice(&0x40u32.to_be_bytes());
        let n2 = b"fallback/payload";
        image[e + 24..e + 24 + n2.len()].copy_from_slice(n2);
        image[e + 0x40..e + 0x40 + payload.len()].copy_from_slice(payload);
        // end-relative header pointer (signed) at image end
        let rel = 0x200i32 - image.len() as i32;
        let l = image.len();
        image[l - 4..l].copy_from_slice(&rel.to_le_bytes());

        let report = inspect_coreboot(&image);
        let cbfs = report.cbfs.expect("cbfs");
        assert!(cbfs.header.is_some());
        assert_eq!(cbfs.header.as_ref().unwrap().header_offset, 0x200);
        assert_eq!(cbfs.file_count, 2);
        assert_eq!(cbfs.files[0].name, "cbfs master header");
        assert_eq!(cbfs.files[0].type_name, "cbfs header");
        assert_eq!(cbfs.files[1].name, "fallback/payload");
        assert_eq!(cbfs.files[1].type_name, "simple elf");
        assert_eq!(cbfs.files[1].len, payload.len() as u32);
    }
}
