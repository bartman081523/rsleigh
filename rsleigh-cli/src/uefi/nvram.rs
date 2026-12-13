//! AMI NVRAM (`NVAR`) store parser, recursive nested default scanner, and variable diffing.
//!
//! Ported from REA UEFI NVRAM modules (`ML6/rea`, MIT License).

use super::{hex_lower, read_u16_le, read_u24_le, sha256_hex};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize)]
pub struct NvarEntry {
    pub offset: usize,
    pub size: usize,
    pub attributes: u8,
    pub valid: bool,
    pub data_only: bool,
    pub ascii_name: bool,
    pub local_guid: bool,
    pub ext_header: bool,
    pub guid: Option<String>,
    pub name: String,
    pub data_hex_preview: String,
    pub data_sha256: String,
    pub data_len: usize,
    pub source_path: String,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NvramStore {
    pub source_path: String,
    pub offset: usize,
    pub entry_count: usize,
    pub entries: Vec<NvarEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NvramScanReport {
    pub image_sha256: String,
    pub store_count: usize,
    pub total_entries: usize,
    pub valid_entries: usize,
    pub stores: Vec<NvramStore>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NvramByteDelta {
    pub offset: usize,
    pub old_byte: u8,
    pub new_byte: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct NvramDiffEntry {
    pub status: &'static str,
    pub key: String,
    pub old_size: Option<usize>,
    pub new_size: Option<usize>,
    pub changed_byte_count: usize,
    pub deltas_sample: Vec<NvramByteDelta>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NvramDiffReport {
    pub old_sha256: String,
    pub new_sha256: String,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
    pub changes: Vec<NvramDiffEntry>,
}

pub fn scan_nvram_bytes(data: &[u8], source_path: &str) -> NvramScanReport {
    let mut stores = Vec::new();
    let mut visited_regions = HashSet::new();
    scan_buffer_recursive(data, source_path, 0, &mut stores, &mut visited_regions);
    let total_entries = stores.iter().map(|s| s.entry_count).sum();
    let valid_entries = stores
        .iter()
        .flat_map(|s| s.entries.iter())
        .filter(|e| e.valid)
        .count();
    NvramScanReport {
        image_sha256: sha256_hex(data),
        store_count: stores.len(),
        total_entries,
        valid_entries,
        stores,
    }
}

pub fn scan_nvram_image(data: &[u8], payloads: &[(String, Vec<u8>)]) -> NvramScanReport {
    let mut stores = Vec::new();
    let mut visited_regions = HashSet::new();
    scan_buffer_recursive(data, "raw-image", 0, &mut stores, &mut visited_regions);
    for (path, bytes) in payloads {
        scan_buffer_recursive(bytes, path, 0, &mut stores, &mut visited_regions);
    }
    let total_entries = stores.iter().map(|s| s.entry_count).sum();
    let valid_entries = stores
        .iter()
        .flat_map(|s| s.entries.iter())
        .filter(|e| e.valid)
        .count();
    NvramScanReport {
        image_sha256: sha256_hex(data),
        store_count: stores.len(),
        total_entries,
        valid_entries,
        stores,
    }
}

fn scan_buffer_recursive(
    buf: &[u8],
    source_path: &str,
    depth: usize,
    out_stores: &mut Vec<NvramStore>,
    visited: &mut HashSet<String>,
) {
    if depth > 4 || buf.len() < 12 {
        return;
    }
    let key = format!("{source_path}@{}", sha256_hex(buf));
    if !visited.insert(key) {
        return;
    }

    let mut pos = 0usize;
    let mut nested_payloads: Vec<(String, Vec<u8>)> = Vec::new();

    while pos + 10 <= buf.len() {
        let Some(rel) = buf[pos..].windows(4).position(|w| w == b"NVAR") else {
            break;
        };
        let start = pos + rel;
        let mut cursor = start;
        let mut entries = Vec::new();
        let mut store_valid = false;

        while cursor + 10 <= buf.len() && &buf[cursor..cursor + 4] == b"NVAR" {
            let size = read_u16_le(buf, cursor + 4).unwrap_or(0) as usize;
            if size < 10 || cursor + size > buf.len() {
                break;
            }
            store_valid = true;
            let _next = read_u24_le(buf, cursor + 6).unwrap_or(0);
            let attr = buf[cursor + 9];
            let valid = (attr & 0x80) != 0;
            let ext_header = (attr & 0x10) != 0;
            let data_only = (attr & 0x08) != 0;
            let local_guid = (attr & 0x04) != 0;
            let ascii_name = (attr & 0x02) != 0;

            let mut p = cursor + 10;
            let mut guid: Option<String> = None;
            if !data_only && !local_guid && p + 16 <= cursor + size {
                guid = super::format_guid_le(&buf[p..p + 16]);
                p += 16;
            } else if !data_only && local_guid && p < cursor + size {
                guid = Some(format!("local-index:{}", buf[p]));
                p += 1;
            }

            let name = if data_only {
                format!("data_only@0x{cursor:x}")
            } else if ascii_name {
                let mut end = p;
                while end < cursor + size && buf[end] != 0 {
                    end += 1;
                }
                let s = String::from_utf8_lossy(&buf[p..end]).into_owned();
                p = (end + 1).min(cursor + size);
                s
            } else {
                let mut units = Vec::new();
                while p + 2 <= cursor + size {
                    let ch = u16::from_le_bytes([buf[p], buf[p + 1]]);
                    p += 2;
                    if ch == 0 {
                        break;
                    }
                    units.push(ch);
                }
                String::from_utf16_lossy(&units)
            };

            let data_end = if ext_header && p < cursor + size {
                // AMI NVAR extended header appends trailing extSize (2 bytes) / flags at end of record.
                let ext_len = read_u16_le(buf, cursor + size - 2).unwrap_or(0) as usize;
                if ext_len >= 2 && ext_len <= (cursor + size).saturating_sub(p) {
                    cursor + size - ext_len
                } else {
                    cursor + size
                }
            } else {
                cursor + size
            };

            let payload = if p <= data_end {
                &buf[p..data_end]
            } else {
                &[]
            };

            if payload.windows(4).any(|w| w == b"NVAR") {
                nested_payloads.push((format!("{source_path}/{name}"), payload.to_vec()));
            } else if payload.windows(5).any(|w| w == b"NVRAM") {
                // AMI StdDefaults inner packed table (`NVRAM` prefixed entries)
                parse_stddefaults_blob(payload, &format!("{source_path}/{name}"), &mut entries);
            }

            entries.push(NvarEntry {
                offset: cursor,
                size,
                attributes: attr,
                valid,
                data_only,
                ascii_name,
                local_guid,
                ext_header,
                guid,
                name,
                data_hex_preview: hex_lower(&payload[..payload.len().min(32)]),
                data_sha256: sha256_hex(payload),
                data_len: payload.len(),
                source_path: source_path.to_string(),
                data: payload.to_vec(),
            });

            cursor += size;
        }

        if store_valid && !entries.is_empty() {
            out_stores.push(NvramStore {
                source_path: source_path.to_string(),
                offset: start,
                entry_count: entries.len(),
                entries,
            });
            pos = cursor.max(start + 4);
        } else {
            pos = start + 4;
        }
    }

    for (child_path, child_bytes) in nested_payloads {
        scan_buffer_recursive(&child_bytes, &child_path, depth + 1, out_stores, visited);
    }
}

fn parse_stddefaults_blob(buf: &[u8], source_path: &str, out_entries: &mut Vec<NvarEntry>) {
    // AMI StdDefaults contains records tagged with ASCII `NVRAM` (`NV`..`AM`).
    let mut pos = 0usize;
    while pos + 16 <= buf.len() {
        let Some(rel) = buf[pos..].windows(5).position(|w| w == b"NVRAM") else {
            break;
        };
        let sig = pos + rel;
        let len_off = sig + 5;
        let Some(rec_size) = read_u16_le(buf, len_off).map(|v| v as usize) else {
            break;
        };
        if rec_size < 12 || sig + rec_size > buf.len() {
            pos = sig + 5;
            continue;
        }
        // Standard AMI StdDefaults record has attr/u32 + state + GUID/Name or ASCII/UTF-16 name
        let name_start = sig + 12;
        if name_start < sig + rec_size {
            let mut end = name_start;
            while end < sig + rec_size && buf[end].is_ascii_graphic() {
                end += 1;
            }
            if end > name_start && end < sig + rec_size && buf[end] == 0 {
                let name = String::from_utf8_lossy(&buf[name_start..end]).into_owned();
                let data_start = end + 1;
                let payload = &buf[data_start..sig + rec_size];
                out_entries.push(NvarEntry {
                    offset: sig,
                    size: rec_size,
                    attributes: 0x80,
                    valid: true,
                    data_only: false,
                    ascii_name: true,
                    local_guid: false,
                    ext_header: false,
                    guid: None,
                    name,
                    data_hex_preview: hex_lower(&payload[..payload.len().min(32)]),
                    data_sha256: sha256_hex(payload),
                    data_len: payload.len(),
                    source_path: source_path.to_string(),
                    data: payload.to_vec(),
                });
            }
        }
        pos = sig + rec_size.max(5);
    }
}

fn collect_nvram_map(rep: &NvramScanReport) -> BTreeMap<String, &NvarEntry> {
    let mut map = BTreeMap::new();
    for store in &rep.stores {
        for e in &store.entries {
            if !e.valid || e.data_only {
                continue;
            }
            let k = match &e.guid {
                Some(g) => format!("{g}:{}", e.name),
                None => e.name.clone(),
            };
            map.insert(k, e);
        }
    }
    map
}

pub fn diff_nvram_reports(old_rep: &NvramScanReport, new_rep: &NvramScanReport) -> NvramDiffReport {
    let old_map = collect_nvram_map(old_rep);
    let new_map = collect_nvram_map(new_rep);

    let mut added = 0usize;
    let mut removed = 0usize;
    let mut modified = 0usize;
    let mut unchanged = 0usize;
    let mut changes = Vec::new();

    for (k, o) in &old_map {
        match new_map.get(k) {
            None => {
                removed += 1;
                changes.push(NvramDiffEntry {
                    status: "removed",
                    key: k.clone(),
                    old_size: Some(o.data.len()),
                    new_size: None,
                    changed_byte_count: o.data.len(),
                    deltas_sample: Vec::new(),
                });
            }
            Some(n) => {
                if o.data == n.data {
                    unchanged += 1;
                } else {
                    modified += 1;
                    let shared = o.data.len().min(n.data.len());
                    let mut deltas = Vec::new();
                    let mut diff_count = o.data.len().abs_diff(n.data.len());
                    for i in 0..shared {
                        if o.data[i] != n.data[i] {
                            diff_count += 1;
                            if deltas.len() < 32 {
                                deltas.push(NvramByteDelta {
                                    offset: i,
                                    old_byte: o.data[i],
                                    new_byte: n.data[i],
                                });
                            }
                        }
                    }
                    changes.push(NvramDiffEntry {
                        status: "modified",
                        key: k.clone(),
                        old_size: Some(o.data.len()),
                        new_size: Some(n.data.len()),
                        changed_byte_count: diff_count,
                        deltas_sample: deltas,
                    });
                }
            }
        }
    }

    for (k, n) in &new_map {
        if !old_map.contains_key(k) {
            added += 1;
            changes.push(NvramDiffEntry {
                status: "added",
                key: k.clone(),
                old_size: None,
                new_size: Some(n.data.len()),
                changed_byte_count: n.data.len(),
                deltas_sample: Vec::new(),
            });
        }
    }

    NvramDiffReport {
        old_sha256: old_rep.image_sha256.clone(),
        new_sha256: new_rep.image_sha256.clone(),
        added,
        removed,
        modified,
        unchanged,
        changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_nvar_entry(name: &[u8], guid: [u8; 16], data: &[u8]) -> Vec<u8> {
        let size = 10 + 16 + name.len() + 1 + data.len();
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(b"NVAR");
        out.extend_from_slice(&(size as u16).to_le_bytes());
        out.extend_from_slice(&[0xFF, 0xFF, 0xFF]); // next
        out.push(0x82); // VALID (0x80) | ASCII_NAME (0x02)
        out.extend_from_slice(&guid);
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn parses_nvar_chain_and_diffs_changes() {
        let g = [0x12u8; 16];
        let mut a = build_nvar_entry(b"Setup", g, &[0x01, 0x0F, 0x03]);
        a.extend_from_slice(&build_nvar_entry(b"BootOrder", g, &[0x00, 0x01]));
        let mut b = build_nvar_entry(b"Setup", g, &[0x01, 0x00, 0x03]);
        b.extend_from_slice(&build_nvar_entry(b"BootOrder", g, &[0x00, 0x01]));

        let ra = scan_nvram_bytes(&a, "old");
        let rb = scan_nvram_bytes(&b, "new");
        assert_eq!(ra.valid_entries, 2);
        assert_eq!(ra.stores[0].entries[0].name, "Setup");
        let diff = diff_nvram_reports(&ra, &rb);
        assert_eq!(diff.modified, 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.changes[0].deltas_sample[0].offset, 1);
        assert_eq!(diff.changes[0].deltas_sample[0].old_byte, 0x0F);
        assert_eq!(diff.changes[0].deltas_sample[0].new_byte, 0x00);
    }
}
