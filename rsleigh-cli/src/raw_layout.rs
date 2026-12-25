//! Generic firmware container inspection and segmented raw-image loading.
//!
//! Two independent capabilities live here:
//!
//! * `inspect_container` recognises common firmware containers (generic
//!   32-byte-entry TOC tables, ELF program headers, LZ4 frames, zip and tar)
//!   and reports a stable `rsleigh.container-inspect/v1` JSON document. It is
//!   intentionally format-based rather than vendor- or model-specific.
//! * `parse_raw_mode` resolves `--raw`, `--layout` (`raw-segments/v1`) and
//!   repeated `--segment offset:size:base[:name]` arguments into a list of
//!   [`RawSegment`] values with virtual load addresses. The CLI raw engine
//!   scans each segment independently and validates cross-segment branch
//!   targets against the union of segment ranges.

use rsleigh_api::Architecture;
use serde_json::{json, Value};
use std::path::{Component, Path};

/// One loaded raw segment with its virtual load address.
#[derive(Clone, Debug)]
pub struct RawSegment {
    pub name: String,
    pub load_addr: u64,
    pub kind: String,
    /// Offset of the segment bytes in the original source file.
    pub file_offset: u64,
    pub data: Vec<u8>,
}

impl RawSegment {
    pub fn end_addr(&self) -> u64 {
        self.load_addr.saturating_add(self.data.len() as u64)
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.load_addr && addr < self.end_addr()
    }
}

pub fn parse_arch(arch_str: &str) -> Option<Architecture> {
    match arch_str {
        "x86-64" | "x86_64" | "x64" => Some(Architecture::X86_64),
        "x86-32" | "x86" | "i386" => Some(Architecture::X86_32),
        "arm32" | "arm" | "ARM32" => Some(Architecture::ARM32),
        "aarch64" | "arm64" | "AArch64" => Some(Architecture::AArch64),
        "mips32" | "mips" | "MIPS32" => Some(Architecture::MIPS32),
        "riscv64" | "riscv" | "RISCV64" => Some(Architecture::RiscV64),
        _ => None,
    }
}

pub fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if t.is_empty() {
        None
    } else {
        t.parse::<u64>().ok()
    }
}

fn value_as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_u64_auto(s),
        _ => None,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------
// Generic 32-byte-entry table detection
// ---------------------------------------------------------------------------

const MAX_TOC_ENTRIES: usize = 64;
const MAX_FILE_TAIL_SLACK: u64 = 1 << 20;

pub fn segment_kind(tag: &str, flags: u32) -> &'static str {
    let lowered = tag.to_lowercase();
    if lowered.contains("toc") {
        return "toc";
    }
    if lowered.contains("offset") {
        return "metadata";
    }
    if lowered == "nv" || lowered == "nvdata" {
        return "nv";
    }
    if lowered.contains("boot")
        || lowered.contains("main")
        || lowered.contains("code")
        || lowered.contains("modem")
    {
        return "code";
    }
    if flags == 2 {
        return "code";
    }
    "data"
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn detect_generic_toc(data: &[u8]) -> Option<Value> {
    let file_size = data.len() as u64;
    if file_size < 64 || data.len() < 64 {
        return None;
    }
    let max_entries = MAX_TOC_ENTRIES.min(data.len() / 32);
    let mut entries: Vec<Value> = Vec::new();
    let mut terminator: Option<usize> = None;
    for index in 0..max_entries {
        let chunk = &data[index * 32..(index + 1) * 32];
        if chunk.iter().all(|&b| b == 0) {
            terminator = Some(index);
            break;
        }
        let raw_tag = chunk[..12]
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[])
            .iter()
            .copied()
            .rev()
            .skip_while(|b| *b == b' ' || *b == 0)
            .collect::<Vec<u8>>()
            .into_iter()
            .rev()
            .collect::<Vec<u8>>();
        if raw_tag.len() < 2 || raw_tag.len() > 12 {
            return None;
        }
        if !raw_tag.iter().all(|&b| (0x20..0x7f).contains(&b)) {
            return None;
        }
        let tag = std::str::from_utf8(&raw_tag).ok()?.to_string();
        let offset = read_u32_le(chunk, 12)?;
        let load_addr = read_u32_le(chunk, 16)?;
        let size = read_u32_le(chunk, 20)?;
        let checksum = read_u32_le(chunk, 24)?;
        let flags = read_u32_le(chunk, 28)?;
        if size == 0 {
            return None;
        }
        let kind = segment_kind(&tag, flags);
        entries.push(json!({
            "index": index,
            "tag": tag,
            "offset": offset,
            "load_addr": load_addr,
            "size": size,
            "checksum": checksum,
            "flags": flags,
            "kind": kind,
            "file_backed": offset > 0 && offset as u64 <= file_size,
        }));
    }
    let terminator = terminator?;
    if entries.len() < 2 {
        return None;
    }
    let header_entry = &entries[0];
    let header_size = header_entry["size"].as_u64()?;
    if header_size < 64 || header_size % 32 != 0 || header_size > file_size {
        return None;
    }
    if header_entry["offset"].as_u64()? != 0 {
        return None;
    }
    if (terminator * 32) as u64 >= header_size {
        return None;
    }
    let has_load = entries[1..]
        .iter()
        .any(|e| e["load_addr"].as_u64().unwrap_or(0) != 0);
    let has_file_backing = entries[1..].iter().any(|e| {
        let off = e["offset"].as_u64().unwrap_or(0);
        off > 0 && off <= file_size
    });
    if !has_load || !has_file_backing {
        return None;
    }
    for entry in &entries[1..] {
        let offset = entry["offset"].as_u64()?;
        let size = entry["size"].as_u64()?;
        if offset > file_size {
            return None;
        }
        if offset > 0 && offset.saturating_add(size) > file_size.saturating_add(MAX_FILE_TAIL_SLACK)
        {
            return None;
        }
    }
    let vendor = if entries.iter().any(|e| {
        e["tag"]
            .as_str()
            .map(|t| t.eq_ignore_ascii_case("TOC"))
            .unwrap_or(false)
    }) {
        Value::String("samsung".to_string())
    } else {
        Value::Null
    };
    Some(json!({
        "vendor": vendor,
        "header_size": header_size,
        "entry_count": entries.len(),
        "terminator_index": terminator,
        "entries": entries,
    }))
}

fn detect_format(data: &[u8]) -> &'static str {
    if data.len() >= 4 && data[..4] == [0x04, 0x22, 0x4d, 0x18] {
        return "lz4";
    }
    if data.starts_with(b"\x7fELF") {
        return "elf";
    }
    if data.len() >= 4
        && data[0] == b'P'
        && data[1] == b'K'
        && matches!(
            (data[2], data[3]),
            (3, 4) | (5, 6) | (7, 8) | (1, 2)
        )
    {
        return "zip";
    }
    if data.len() > 262 && &data[257..262] == b"ustar" {
        return "tar";
    }
    if detect_generic_toc(data).is_some() {
        return "generic_toc";
    }
    "raw"
}

// ---------------------------------------------------------------------------
// Minimal ELF program-header view (no goblin dependency needed)
// ---------------------------------------------------------------------------

fn read_elf_u16(data: &[u8], off: usize, little: bool) -> Option<u16> {
    if off + 2 > data.len() {
        return None;
    }
    let b = [data[off], data[off + 1]];
    Some(if little {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read_elf_u32(data: &[u8], off: usize, little: bool) -> Option<u32> {
    if off + 4 > data.len() {
        return None;
    }
    let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
    Some(if little {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn read_elf_u64(data: &[u8], off: usize, little: bool) -> Option<u64> {
    if off + 8 > data.len() {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[off..off + 8]);
    Some(if little {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    })
}

fn inspect_elf(data: &[u8]) -> Value {
    let mut out = json!({
        "arch": Value::Null,
        "class": Value::Null,
        "endianness": Value::Null,
        "entry": 0u64,
        "segments": [],
        "entry_points": [],
        "warnings": [],
    });
    if data.len() < 52 {
        out["warnings"] = json!(["ELF header is truncated"]);
        return out;
    }
    let class = data[4];
    let endian = data[5];
    let little = endian == 1;
    let arch = match read_elf_u16(data, 18, little).unwrap_or(0) {
        40 => "arm32",
        183 => "aarch64",
        3 => "x86-32",
        62 => "x86-64",
        8 => "mips32",
        243 => "riscv64",
        _ => "",
    };
    out["arch"] = if arch.is_empty() {
        Value::Null
    } else {
        Value::String(arch.to_string())
    };
    out["class"] = json!(if class == 1 {
        "32"
    } else if class == 2 {
        "64"
    } else {
        "unknown"
    });
    out["endianness"] = json!(if little { "little" } else { "big" });
    let (e_entry, e_phoff, e_phentsize, e_phnum) = if class == 1 {
        (
            read_elf_u32(data, 24, little).unwrap_or(0) as u64,
            read_elf_u32(data, 28, little).unwrap_or(0) as u64,
            read_elf_u16(data, 42, little).unwrap_or(0) as usize,
            read_elf_u16(data, 44, little).unwrap_or(0) as usize,
        )
    } else if class == 2 {
        if data.len() < 64 {
            out["warnings"] = json!(["ELF64 header is truncated"]);
            return out;
        }
        (
            read_elf_u64(data, 24, little).unwrap_or(0),
            read_elf_u64(data, 32, little).unwrap_or(0),
            read_elf_u16(data, 54, little).unwrap_or(0) as usize,
            read_elf_u16(data, 56, little).unwrap_or(0) as usize,
        )
    } else {
        out["warnings"] = json!(["unknown ELF class"]);
        return out;
    };
    out["entry"] = json!(e_entry);
    let mut segments = Vec::new();
    let mut entry_points = Vec::new();
    for index in 0..e_phnum.min(256) {
        let off = match e_phoff
            .checked_add((index * e_phentsize) as u64)
            .and_then(|v| usize::try_from(v).ok())
        {
            Some(v) => v,
            None => break,
        };
        if off + e_phentsize > data.len() || e_phentsize == 0 {
            break;
        }
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz) = if class == 1 {
            if e_phentsize < 32 {
                break;
            }
            (
                read_elf_u32(data, off, little).unwrap_or(0),
                read_elf_u32(data, off + 24, little).unwrap_or(0),
                read_elf_u32(data, off + 4, little).unwrap_or(0) as u64,
                read_elf_u32(data, off + 8, little).unwrap_or(0) as u64,
                read_elf_u32(data, off + 16, little).unwrap_or(0) as u64,
            )
        } else {
            if e_phentsize < 56 {
                break;
            }
            (
                read_elf_u32(data, off, little).unwrap_or(0),
                read_elf_u32(data, off + 4, little).unwrap_or(0),
                read_elf_u64(data, off + 8, little).unwrap_or(0),
                read_elf_u64(data, off + 16, little).unwrap_or(0),
                read_elf_u64(data, off + 32, little).unwrap_or(0),
            )
        };
        if p_type != 1 || p_filesz == 0 {
            continue;
        }
        let kind = if p_flags & 0x1 != 0 { "code" } else { "data" };
        let name = format!("LOAD_{index}");
        segments.push(json!({
            "name": name,
            "file_offset": p_offset,
            "load_addr": p_vaddr,
            "size": p_filesz,
            "kind": kind,
            "flags": p_flags,
            "file_backed": p_offset.saturating_add(p_filesz) <= data.len() as u64,
        }));
        if (p_flags & 0x1 != 0 && entry_points.is_empty())
            || (e_entry >= p_vaddr && e_entry < p_vaddr.saturating_add(p_filesz))
        {
            entry_points.push(json!({
                "name": if entry_points.is_empty() { "entry" } else { "segment" },
                "addr": e_entry,
                "segment": name,
            }));
        }
    }
    out["segments"] = Value::Array(segments);
    out["entry_points"] = Value::Array(entry_points);
    out
}

/// Inspect a firmware container without extracting it.
pub fn inspect_container(path: &str, data: &[u8]) -> Value {
    let format = detect_format(data);
    let mut warnings: Vec<String> = Vec::new();
    let mut vendor = Value::Null;
    let mut header_size: u64 = 0;
    let mut entries: Vec<Value> = Vec::new();
    let mut segments: Vec<Value> = Vec::new();
    let mut entry_points: Vec<Value> = Vec::new();
    let mut extra = serde_json::Map::new();

    match format {
        "generic_toc" => {
            if let Some(toc) = detect_generic_toc(data) {
                vendor = toc["vendor"].clone();
                header_size = toc["header_size"].as_u64().unwrap_or(0);
                if let Some(entry_list) = toc["entries"].as_array() {
                    entries = entry_list.clone();
                    for entry in entry_list {
                        let idx = entry["index"].as_u64().unwrap_or(0);
                        let tag = entry["tag"].as_str().unwrap_or("").to_string();
                        let kind = entry["kind"].as_str().unwrap_or("data").to_string();
                        let offset = entry["offset"].as_u64().unwrap_or(0);
                        let size = entry["size"].as_u64().unwrap_or(0);
                        let load_addr = entry["load_addr"].as_u64().unwrap_or(0);
                        let file_backed =
                            entry["file_backed"].as_bool().unwrap_or(false);
                        if idx == 0 || kind == "toc" {
                            continue;
                        }
                        let usable = file_backed
                            && offset.saturating_add(size) <= data.len() as u64;
                        if usable {
                            segments.push(json!({
                                "index": idx,
                                "name": tag,
                                "file_offset": offset,
                                "load_addr": load_addr,
                                "size": size,
                                "kind": kind,
                                "flags": entry["flags"].clone(),
                                "file_backed": true,
                            }));
                        }
                        if kind == "code" && load_addr != 0 {
                            entry_points.push(json!({
                                "name": tag,
                                "addr": load_addr,
                                "segment": tag,
                            }));
                        }
                    }
                }
            } else {
                warnings.push("generic table detected but failed validation".to_string());
            }
        }
        "elf" => {
            let elf = inspect_elf(data);
            if let Some(arr) = elf["segments"].as_array() {
                segments = arr.clone();
            }
            if let Some(arr) = elf["entry_points"].as_array() {
                entry_points = arr.clone();
            }
            if let Some(arr) = elf["warnings"].as_array() {
                for w in arr {
                    if let Some(s) = w.as_str() {
                        warnings.push(s.to_string());
                    }
                }
            }
            if let Some(v) = elf.get("arch") {
                extra.insert("arch".to_string(), v.clone());
            }
            if let Some(v) = elf.get("class") {
                extra.insert("class".to_string(), v.clone());
            }
            if let Some(v) = elf.get("endianness") {
                extra.insert("endianness".to_string(), v.clone());
            }
            if let Some(v) = elf.get("entry") {
                extra.insert("entry".to_string(), v.clone());
            }
        }
        "lz4" | "tar" | "zip" => {
            warnings.push(format!(
                "{} container detected; extract it before code analysis",
                format
            ));
        }
        _ => {
            warnings.push(
                "not a recognised structured container; treating as a raw image".to_string(),
            );
        }
    }

    let mut report = json!({
        "schema": "rsleigh.container-inspect/v1",
        "source": path,
        "size": data.len(),
        "sha256": sha256_hex(data),
        "format": format,
        "vendor": vendor,
        "header_size": header_size,
        "entries": entries,
        "segments": segments,
        "entry_points": entry_points,
        "warnings": warnings,
    });
    if let Some(obj) = report.as_object_mut() {
        for (k, v) in extra {
            obj.insert(k, v);
        }
    }
    report
}

/// Human-readable rendering of an `inspect_container` report.
pub fn format_container_inspect_text(report: &Value) -> String {
    let mut out = String::new();
    let source = report["source"].as_str().unwrap_or("");
    let format = report["format"].as_str().unwrap_or("unknown");
    out.push_str(&format!("Container: {}\n", source));
    out.push_str(&format!("  format: {}", format));
    if let Some(vendor) = report["vendor"].as_str() {
        out.push_str(&format!(" (vendor: {})", vendor));
    }
    out.push('\n');
    out.push_str(&format!(
        "  size: {} bytes\n  sha256: {}\n",
        report["size"].as_u64().unwrap_or(0),
        report["sha256"].as_str().unwrap_or("")
    ));
    if let Some(header) = report["header_size"].as_u64() {
        if header > 0 {
            out.push_str(&format!("  header_size: {} bytes\n", header));
        }
    }
    if let Some(entries) = report["entries"].as_array() {
        if !entries.is_empty() {
            out.push_str(&format!("  entries ({}):\n", entries.len()));
            for entry in entries {
                out.push_str(&format!(
                    "    [{}] {} offset={:#x} load={:#x} size={:#x} flags={:#x} kind={}\n",
                    entry["index"].as_u64().unwrap_or(0),
                    entry["tag"].as_str().unwrap_or("-"),
                    entry["offset"].as_u64().unwrap_or(0),
                    entry["load_addr"].as_u64().unwrap_or(0),
                    entry["size"].as_u64().unwrap_or(0),
                    entry["flags"].as_u64().unwrap_or(0),
                    entry["kind"].as_str().unwrap_or("-"),
                ));
            }
        }
    }
    if let Some(segments) = report["segments"].as_array() {
        if !segments.is_empty() && format != "generic_toc" {
            out.push_str(&format!("  segments ({}):\n", segments.len()));
            for seg in segments {
                out.push_str(&format!(
                    "    {} offset={:#x} load={:#x} size={:#x} kind={}\n",
                    seg["name"].as_str().unwrap_or("-"),
                    seg["file_offset"].as_u64().unwrap_or(0),
                    seg["load_addr"].as_u64().unwrap_or(0),
                    seg["size"].as_u64().unwrap_or(0),
                    seg["kind"].as_str().unwrap_or("-"),
                ));
            }
        }
    }
    if let Some(points) = report["entry_points"].as_array() {
        if !points.is_empty() {
            out.push_str("  entry_points:\n");
            for p in points {
                out.push_str(&format!(
                    "    {:#x}  {} ({})\n",
                    p["addr"].as_u64().unwrap_or(0),
                    p["name"].as_str().unwrap_or("-"),
                    p["segment"].as_str().unwrap_or("-"),
                ));
            }
        }
    }
    if let Some(warnings) = report["warnings"].as_array() {
        for w in warnings {
            if let Some(s) = w.as_str() {
                out.push_str(&format!("  warning: {}\n", s));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Segmented raw-mode loading
// ---------------------------------------------------------------------------

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    for i in 0..args.len() {
        if args[i] == flag {
            if let Some(v) = args.get(i + 1) {
                values.push(v.clone());
            }
        }
    }
    values
}

fn safe_layout_path(base_dir: &Path, file: &str) -> Result<PathBuf, String> {
    let path = Path::new(file);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "segment file path must stay inside the layout directory: {}",
                    file
                ))
            }
        }
    }
    Ok(base_dir.join(path))
}

use std::path::PathBuf;

/// Load a `raw-segments/v1` layout from disk.
///
/// Segments with a `file` field resolve relative to the layout directory.
/// Segments without a `file` field are sliced out of `fallback_data` using
/// `file_offset` (or `source_offset`) and `size`.
pub fn load_layout_file(
    layout_path: &str,
    fallback_data: &[u8],
) -> Result<(Option<Architecture>, Vec<RawSegment>), String> {
    let path = Path::new(layout_path);
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read layout {}: {}", layout_path, e))?;
    let layout: Value = serde_json::from_str(&text)
        .map_err(|e| format!("invalid layout JSON {}: {}", layout_path, e))?;
    let schema = layout.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if schema != "raw-segments/v1" {
        return Err(format!(
            "unsupported layout schema {:?} (expected raw-segments/v1)",
            schema
        ));
    }
    let arch = layout
        .get("arch")
        .and_then(|v| v.as_str())
        .and_then(parse_arch);
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let seg_list = layout
        .get("segments")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("layout {} has no segments array", layout_path))?;
    let mut segments = Vec::new();
    for (idx, seg) in seg_list.iter().enumerate() {
        let obj = seg
            .as_object()
            .ok_or_else(|| format!("layout segment {} is not an object", idx))?;
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("seg{}", idx));
        let kind = obj
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("code")
            .to_string();
        let load_addr = obj.get("load_addr").and_then(value_as_u64).unwrap_or(0);
        let declared_size = obj.get("size").and_then(value_as_u64);
        let file_off = obj.get("file_offset").and_then(value_as_u64).unwrap_or(0);

        let (bytes, source_offset) =
            if let Some(file_val) = obj.get("file").and_then(|v| v.as_str()) {
                let full_path = safe_layout_path(base_dir, file_val)?;
                let file_data = std::fs::read(&full_path).map_err(|e| {
                    format!(
                        "cannot read segment file {} ({}): {}",
                        file_val,
                        full_path.display(),
                        e
                    )
                })?;
                let start = usize::try_from(file_off)
                    .map_err(|_| format!("segment {} file_offset overflows", name))?;
                if start > file_data.len() {
                    return Err(format!(
                        "segment {} file_offset {:#x} is past end of {} ({} bytes)",
                        name,
                        file_off,
                        file_val,
                        file_data.len()
                    ));
                }
                let size = match declared_size {
                    Some(s) => usize::try_from(s)
                        .map_err(|_| format!("segment {} size overflows", name))?,
                    None => file_data.len() - start,
                };
                if start.saturating_add(size) > file_data.len() {
                    return Err(format!(
                        "segment {} range {:#x}+{:#x} exceeds {} ({} bytes)",
                        name,
                        file_off,
                        size,
                        file_val,
                        file_data.len()
                    ));
                }
                (
                    file_data[start..start + size].to_vec(),
                    file_off.saturating_add(start as u64),
                )
            } else {
                let fallback_off = obj
                    .get("source_offset")
                    .and_then(value_as_u64)
                    .unwrap_or(file_off);
                let start = usize::try_from(fallback_off).map_err(|_| {
                    format!("segment {} source_offset overflows", name)
                })?;
                if start > fallback_data.len() {
                    return Err(format!(
                        "segment {} offset {:#x} is past end of input image ({} bytes)",
                        name,
                        fallback_off,
                        fallback_data.len()
                    ));
                }
                let size = match declared_size {
                    Some(s) => usize::try_from(s)
                        .map_err(|_| format!("segment {} size overflows", name))?,
                    None => fallback_data.len() - start,
                };
                if start.saturating_add(size) > fallback_data.len() {
                    return Err(format!(
                        "segment {} range {:#x}+{:#x} exceeds input image ({} bytes)",
                        name,
                        fallback_off,
                        size,
                        fallback_data.len()
                    ));
                }
                (fallback_data[start..start + size].to_vec(), fallback_off)
            };
        if bytes.is_empty() {
            continue;
        }
        segments.push(RawSegment {
            name,
            load_addr,
            kind,
            file_offset: source_offset,
            data: bytes,
        });
    }
    if segments.is_empty() {
        return Err(format!(
            "layout {} resolved no non-empty segments",
            layout_path
        ));
    }
    Ok((arch, segments))
}

/// Parse repeated `--segment offset:size:base[:name]` specifications.
pub fn segments_from_specs(
    specs: &[String],
    main_data: &[u8],
    default_base: u64,
) -> Result<Vec<RawSegment>, String> {
    let mut segments = Vec::new();
    for (idx, spec) in specs.iter().enumerate() {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() < 2 || parts.len() > 4 {
            return Err(format!(
                "invalid --segment spec {:?}; expected offset:size:base[:name]",
                spec
            ));
        }
        let offset = parse_u64_auto(parts[0])
            .ok_or_else(|| format!("invalid segment offset in {:?}", spec))?;
        let size = parse_u64_auto(parts[1])
            .ok_or_else(|| format!("invalid segment size in {:?}", spec))?;
        let load_addr = if parts.len() >= 3 && !parts[2].is_empty() {
            parse_u64_auto(parts[2])
                .ok_or_else(|| format!("invalid segment base in {:?}", spec))?
        } else {
            default_base
        };
        let name = if parts.len() >= 4 && !parts[3].is_empty() {
            parts[3].to_string()
        } else {
            format!("seg{}", idx)
        };
        if size == 0 {
            return Err(format!("segment {:?} has zero size", name));
        }
        let start = usize::try_from(offset)
            .map_err(|_| format!("segment {:?} offset overflows", name))?;
        let len = usize::try_from(size)
            .map_err(|_| format!("segment {:?} size overflows", name))?;
        if start > main_data.len() || start.saturating_add(len) > main_data.len() {
            return Err(format!(
                "segment {:?} range {:#x}+{:#x} exceeds input image ({} bytes)",
                name,
                offset,
                size,
                main_data.len()
            ));
        }
        segments.push(RawSegment {
            name,
            load_addr,
            kind: "code".to_string(),
            file_offset: offset,
            data: main_data[start..start + len].to_vec(),
        });
    }
    Ok(segments)
}

/// Resolve CLI raw-mode arguments to `(architecture, segments)`.
///
/// Returns `Ok(None)` when no raw-mode flag is present.
pub fn parse_raw_mode(
    args: &[String],
    main_data: &[u8],
) -> Result<Option<(Architecture, Vec<RawSegment>)>, String> {
    let layout_path = flag_value(args, "--layout").or_else(|| flag_value(args, "--segments-file"));
    let segment_specs = flag_values(args, "--segment");
    let raw_idx = args.iter().position(|a| a == "--raw");
    if raw_idx.is_none() && layout_path.is_none() && segment_specs.is_empty() {
        return Ok(None);
    }
    let explicit_arch = raw_idx.map(|idx| {
        args.get(idx + 1)
            .map(|s| s.as_str())
            .unwrap_or("mips32")
            .to_string()
    });
    let base = flag_value(args, "--base")
        .and_then(|s| parse_u64_auto(&s))
        .unwrap_or(0);

    let mut segments: Vec<RawSegment> = Vec::new();
    let mut layout_arch = None;
    let mut had_layout = false;
    if let Some(lp) = &layout_path {
        let (arch, mut layout_segments) = load_layout_file(lp, main_data)?;
        layout_arch = arch;
        had_layout = true;
        segments.append(&mut layout_segments);
    }
    if !segment_specs.is_empty() {
        let mut extra = segments_from_specs(&segment_specs, main_data, base)?;
        segments.append(&mut extra);
    }

    let arch = if let Some(arch_str) = explicit_arch {
        parse_arch(&arch_str).ok_or_else(|| {
            format!(
                "Unknown arch: {}. Use: x86-64, x86-32, arm32, aarch64, mips32, riscv64",
                arch_str
            )
        })?
    } else if let Some(arch) = layout_arch {
        arch
    } else if had_layout {
        return Err(
            "layout has no supported architecture; pass --raw <arch> or set \"arch\" in layout.json"
                .to_string(),
        );
    } else {
        return Err("raw segment mode requires --raw <arch> or a layout with an arch".to_string());
    };

    if segments.is_empty() {
        if had_layout || !segment_specs.is_empty() {
            return Err("no raw segments configured".to_string());
        }
        // Legacy single-segment raw mode.
        segments.push(RawSegment {
            name: "image".to_string(),
            load_addr: base,
            kind: "code".to_string(),
            file_offset: 0,
            data: main_data.to_vec(),
        });
    }
    Ok(Some((arch, segments)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rsleigh-raw-layout-{name}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_architecture_and_numeric_helpers() {
        assert_eq!(parse_arch("x86-64"), Some(Architecture::X86_64));
        assert_eq!(parse_arch("arm"), Some(Architecture::ARM32));
        assert_eq!(parse_arch("riscv"), Some(Architecture::RiscV64));
        assert_eq!(parse_arch("bogus"), None);
        assert_eq!(parse_u64_auto("0x1000"), Some(0x1000));
        assert_eq!(parse_u64_auto(" 42 "), Some(42));
        assert_eq!(parse_u64_auto("0x"), None);
        assert_eq!(parse_u64_auto(""), None);
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }

    #[test]
    fn segment_kinds_and_ranges_are_consistent() {
        assert_eq!(segment_kind("TOC", 0), "toc");
        assert_eq!(segment_kind("offset_table", 0), "metadata");
        assert_eq!(segment_kind("NV", 0), "nv");
        assert_eq!(segment_kind("boot_code", 1), "code");
        assert_eq!(segment_kind("blob", 2), "code");
        assert_eq!(segment_kind("blob", 0), "data");
        let seg = RawSegment {
            name: "code".to_string(),
            load_addr: 0x1000,
            kind: "code".to_string(),
            file_offset: 0,
            data: vec![1, 2, 3, 4],
        };
        assert_eq!(seg.end_addr(), 0x1004);
        assert!(seg.contains(0x1000));
        assert!(seg.contains(0x1003));
        assert!(!seg.contains(0x1004));
        assert!(!seg.contains(0x0fff));
    }

    #[test]
    fn inspect_container_handles_raw_zip_lz4_and_elf32() {
        let raw = inspect_container("raw.bin", b"plain-bytes");
        assert_eq!(raw["schema"], "rsleigh.container-inspect/v1");
        assert_eq!(raw["format"], "raw");
        assert_eq!(raw["warnings"][0], "not a recognised structured container; treating as a raw image");

        let zip = inspect_container("a.zip", b"PK\x03\x04rest");
        assert_eq!(zip["format"], "zip");
        assert!(zip["warnings"][0].as_str().unwrap().contains("zip container detected"));

        let lz4 = inspect_container("a.lz4", &[0x04, 0x22, 0x4d, 0x18, 0, 0, 0, 0]);
        assert_eq!(lz4["format"], "lz4");

        // Minimal little-endian ELF32 ARM with one PT_LOAD segment.
        let mut elf = vec![0u8; 52 + 32];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // little endian
        elf[18..20].copy_from_slice(&40u16.to_le_bytes()); // e_machine = ARM
        elf[24..28].copy_from_slice(&0x1000u32.to_le_bytes()); // e_entry
        elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 52;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&0x100u32.to_le_bytes()); // p_offset
        elf[ph + 8..ph + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // p_vaddr
        elf[ph + 16..ph + 20].copy_from_slice(&0x10u32.to_le_bytes()); // p_filesz
        elf[ph + 24..ph + 28].copy_from_slice(&5u32.to_le_bytes()); // p_flags = RX
        let report = inspect_container("a.elf", &elf);
        assert_eq!(report["format"], "elf");
        assert_eq!(report["arch"], "arm32");
        assert_eq!(report["class"], "32");
        assert_eq!(report["endianness"], "little");
        assert_eq!(report["entry"], 0x1000);
        assert_eq!(report["segments"][0]["kind"], "code");
        assert_eq!(report["segments"][0]["load_addr"], 0x2000);
    }

    #[test]
    fn layout_file_resolves_relative_segment_files_and_rejects_traversal() {
        let dir = temp_dir("layout");
        std::fs::write(dir.join("code.bin"), [0xAAu8; 8]).unwrap();
        let layout_path = dir.join("layout.json");
        std::fs::write(
            &layout_path,
            r#"{
                "schema": "raw-segments/v1",
                "arch": "arm32",
                "segments": [
                    {"name": "code", "kind": "code", "load_addr": "0x1000", "file": "code.bin"},
                    {"name": "data", "kind": "data", "load_addr": 8192, "file_offset": 0, "size": 4}
                ]
            }"#,
        )
        .unwrap();
        let fallback = vec![0x55u8; 16];
        let (arch, segs) = load_layout_file(layout_path.to_str().unwrap(), &fallback).unwrap();
        assert_eq!(arch, Some(Architecture::ARM32));
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].data, vec![0xAA; 8]);
        assert_eq!(segs[0].load_addr, 0x1000);
        assert_eq!(segs[1].data, vec![0x55; 4]);
        assert_eq!(segs[1].load_addr, 0x2000);

        std::fs::write(
            &layout_path,
            r#"{"schema":"raw-segments/v1","arch":"arm32","segments":[{"file":"../escape.bin"}]}"#,
        )
        .unwrap();
        let err = load_layout_file(layout_path.to_str().unwrap(), &fallback).unwrap_err();
        assert!(err.contains("must stay inside the layout directory"), "{err}");

        std::fs::write(&layout_path, r#"{"schema":"wrong/v1"}"#).unwrap();
        let err = load_layout_file(layout_path.to_str().unwrap(), &fallback).unwrap_err();
        assert!(err.contains("unsupported layout schema"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn segment_specs_and_parse_raw_mode_validate_bounds() {
        let data = vec![0x11u8; 64];
        let specs = vec!["0x10:0x10:0x80000000:main".to_string(), "0:8::hdr".to_string()];
        let segs = segments_from_specs(&specs, &data, 0x4000).unwrap();
        assert_eq!(segs[0].load_addr, 0x8000_0000);
        assert_eq!(segs[0].name, "main");
        assert_eq!(segs[0].data, vec![0x11; 16]);
        assert_eq!(segs[1].load_addr, 0x4000);
        assert_eq!(segs[1].name, "hdr");

        assert!(segments_from_specs(&["0x10".to_string()], &data, 0).is_err());
        assert!(segments_from_specs(&["0:0:0".to_string()], &data, 0).is_err());
        assert!(segments_from_specs(&["0x40:1".to_string()], &data, 0).is_err());

        assert!(parse_raw_mode(&[], &data).unwrap().is_none());
        let (arch, segments) = parse_raw_mode(
            &["--raw".to_string(), "x86-64".to_string(), "--base".to_string(), "0x1000".to_string()],
            &data,
        )
        .unwrap()
        .unwrap();
        assert_eq!(arch, Architecture::X86_64);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].load_addr, 0x1000);
        assert!(parse_raw_mode(&["--raw".to_string(), "bogus".to_string()], &data).is_err());
    }
}
