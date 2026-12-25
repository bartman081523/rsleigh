//! Segmented raw-mode analysis engine.
//!
//! Counterpart to the legacy single-buffer raw path in `cli.rs`. It runs
//! function discovery, decompilation, one-line summaries and vulnerability
//! scanning across a list of [`RawSegment`] values with independent virtual
//! load addresses.

use crate::cli::maybe_annotate_crypto;
use crate::raw_layout::RawSegment;
use pcode_ir::Instruction;
use rsleigh_api::Architecture;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) const VULN_PATTERNS: &[(&str, &str, &str)] = &[
    // Buffer overflows
    (
        "gets(",
        "HIGH",
        "buffer overflow: gets() has no bounds check",
    ),
    (
        "strcpy(",
        "MED",
        "buffer overflow: strcpy() has no bounds check",
    ),
    (
        "strcat(",
        "MED",
        "buffer overflow: strcat() has no bounds check",
    ),
    (
        "sprintf(",
        "MED",
        "buffer overflow/format string: sprintf() no bounds check",
    ),
    (
        "vsprintf(",
        "MED",
        "buffer overflow/format string: vsprintf()",
    ),
    // Format strings
    (
        "printf(param_",
        "HIGH",
        "format string: printf() with user-controlled format",
    ),
    (
        "printf(local_",
        "HIGH",
        "format string: printf() with stack variable format",
    ),
    (
        "fprintf(param_",
        "HIGH",
        "format string: fprintf() with user-controlled format",
    ),
    (
        "syslog(param_",
        "MED",
        "format string: syslog() with user-controlled format",
    ),
    // Command injection
    (
        "system(param_",
        "CRIT",
        "command injection: system() with user-controlled argument",
    ),
    (
        "system(local_",
        "HIGH",
        "command injection: system() with stack variable",
    ),
    (
        "popen(param_",
        "CRIT",
        "command injection: popen() with user-controlled argument",
    ),
    (
        "exec(param_",
        "CRIT",
        "command execution: exec() with user-controlled argument",
    ),
    ("ShellExecute", "MED", "command execution: ShellExecute()"),
    ("WinExec(", "MED", "command execution: WinExec()"),
    ("CreateProcess", "MED", "process creation: CreateProcess()"),
    // Memory issues
    (
        "free(",
        "LOW",
        "potential use-after-free: check if pointer used after free()",
    ),
    ("VirtualAlloc(", "LOW", "executable memory allocation"),
    (
        "VirtualProtect(",
        "MED",
        "memory protection change (DEP bypass)",
    ),
    ("mmap(", "LOW", "memory mapping"),
    // Integer issues
    (
        "malloc(param_",
        "MED",
        "unchecked allocation: malloc() with user-controlled size",
    ),
    (
        "realloc(param_",
        "MED",
        "unchecked reallocation with user-controlled size",
    ),
    // Crypto issues
    (
        "rand()",
        "LOW",
        "weak randomness: rand() is not cryptographically secure",
    ),
    ("srand(", "LOW", "weak randomness: srand() seed"),
    // Info disclosure
    (
        "GetProcAddress(",
        "LOW",
        "dynamic API resolution (anti-analysis)",
    ),
    ("LoadLibrary", "LOW", "dynamic library loading"),
    // SQL injection
    (
        "sqlite3_exec(",
        "MED",
        "potential SQL injection if query contains user input",
    ),
    ("mysql_query(", "MED", "potential SQL injection"),
];

fn segment_for<'a>(segments: &'a [RawSegment], addr: u64) -> Option<(&'a RawSegment, usize)> {
    for seg in segments {
        if addr >= seg.load_addr && addr < seg.end_addr() {
            return Some((seg, (addr - seg.load_addr) as usize));
        }
    }
    None
}

fn any_contains(segments: &[RawSegment], addr: u64) -> bool {
    segment_for(segments, addr).is_some()
}

fn scanable(seg: &RawSegment) -> bool {
    !matches!(seg.kind.as_str(), "toc" | "metadata" | "nv")
}

/// Default number of discovered functions processed by raw summary/vulnscan.
/// Large firmware images can yield thousands of prologue candidates; bounding
/// work keeps the default interactive scan deterministic and bounded.
pub(crate) const DEFAULT_RAW_FUNCTION_LIMIT: usize = 512;

fn raw_function_limit(args: &[String]) -> usize {
    args.iter()
        .position(|a| a == "--max-functions")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_RAW_FUNCTION_LIMIT)
}

fn bounded_symbols(
    symbols: &[(u64, String)],
    limit: usize,
    context: &str,
) -> Vec<(u64, String)> {
    if symbols.len() <= limit {
        return symbols.to_vec();
    }
    eprintln!(
        "Note: {} discovered functions exceed --max-functions {}; scanning the first {} ({})",
        symbols.len(),
        limit,
        limit,
        context
    );
    symbols[..limit].to_vec()
}

fn is_arm_prologue_at(data: &[u8], off: usize) -> bool {
    if off + 4 > data.len() {
        return false;
    }
    let w = u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0; 4]));
    if (w & 0xFFFF0000) == 0xE92D0000 && (w & 0x4000) != 0 {
        return true;
    }
    if (w & 0xFFFF0000) == 0xE92D0000 && (w & 0x4FF0) == 0x4FF0 {
        return true;
    }
    if w == 0xE1A0C00D {
        return true;
    }
    if (w & 0xFFFFFF00) == 0xE24DD000 {
        return true;
    }
    if w == 0xE52DE004 {
        return true;
    }
    if w == 0xE12FFF1E {
        return true;
    }
    if (w & 0x0FFF0000) == 0x092D0000 && (w & 0x4000) != 0 {
        return true;
    }
    false
}

fn is_thumb_prologue_at(data: &[u8], off: usize) -> bool {
    if off + 2 > data.len() {
        return false;
    }
    let b0 = data[off];
    let b1 = data[off + 1];
    if b1 == 0xB5 || b1 == 0xB4 {
        return true;
    }
    if b1 == 0xB0 && (b0 & 0x80) != 0 {
        return true;
    }
    if b0 == 0x2D && b1 == 0xE9 {
        return true;
    }
    if b0 == 0x70 && b1 == 0x47 {
        return true;
    }
    if b0 == 0x4F && b1 == 0xF0 {
        return true;
    }
    false
}

/// Discover function entry points across all scanable raw segments.
pub(crate) fn discover_symbols(
    arch: Architecture,
    segments: &[RawSegment],
) -> Vec<(u64, String)> {
    let mut found: BTreeSet<u64> = BTreeSet::new();
    for seg in segments {
        if !scanable(seg) || seg.data.is_empty() {
            continue;
        }
        let data = &seg.data;
        let base = seg.load_addr;
        found.insert(base);
        match arch {
            Architecture::MIPS32 => {
                let mut be = BTreeSet::new();
                for i in (0..data.len().saturating_sub(3)).step_by(4) {
                    let word =
                        u32::from_be_bytes(data[i..i + 4].try_into().unwrap_or([0; 4]));
                    if (word >> 26) == 3 {
                        let target = ((base + i as u64) & 0xF0000000)
                            | ((word & 0x03FFFFFF) as u64) << 2;
                        if any_contains(segments, target) {
                            be.insert(target);
                        }
                    }
                }
                let mut le = BTreeSet::new();
                for i in (0..data.len().saturating_sub(3)).step_by(4) {
                    let word =
                        u32::from_le_bytes(data[i..i + 4].try_into().unwrap_or([0; 4]));
                    if (word >> 26) == 3 {
                        let target = ((base + i as u64) & 0xF0000000)
                            | ((word & 0x03FFFFFF) as u64) << 2;
                        if any_contains(segments, target) {
                            le.insert(target);
                        }
                    }
                }
                if segments.len() == 1 {
                    if le.len() > be.len() * 2 {
                        eprintln!(
                            "Detected: MIPS little-endian ({} JAL targets)",
                            le.len() + 1
                        );
                    } else {
                        eprintln!(
                            "Detected: MIPS big-endian ({} JAL targets)",
                            be.len() + 1
                        );
                    }
                }
                if le.len() > be.len() * 2 {
                    found.extend(le);
                } else {
                    found.extend(be);
                }
            }
            Architecture::ARM32 => {
                if data.len() >= 8 {
                    let sp_word =
                        u32::from_le_bytes(data[0..4].try_into().unwrap_or([0; 4]));
                    let looks_like_cortex_m = (sp_word & 0xFF00_0000) == 0x2000_0000;
                    if looks_like_cortex_m {
                        let scan_end = 0x400.min(data.len() & !3);
                        for i in (4..scan_end).step_by(4) {
                            if i + 4 > data.len() {
                                break;
                            }
                            let entry = u32::from_le_bytes(
                                data[i..i + 4].try_into().unwrap_or([0; 4]),
                            );
                            if (entry & 1) == 0 {
                                continue;
                            }
                            let target = entry as u64;
                            let canon = target & !1;
                            if any_contains(segments, canon) {
                                found.insert(target);
                            }
                        }
                    }
                }
                // ARM-mode BL.
                for i in (0..data.len().saturating_sub(3)).step_by(4) {
                    let word = u32::from_le_bytes(
                        data[i..i + 4].try_into().unwrap_or([0; 4]),
                    );
                    if (word & 0x0F000000) == 0x0B000000 {
                        let imm24 = word & 0x00FFFFFF;
                        let offset = if imm24 & 0x800000 != 0 {
                            ((imm24 | 0xFF000000) as i32) << 2
                        } else {
                            (imm24 as i32) << 2
                        };
                        let target = (base as i64 + i as i64 + 8 + offset as i64) as u64;
                        if any_contains(segments, target) {
                            found.insert(target);
                        }
                    }
                }
                // ARM BLX(imm).
                for i in (0..data.len().saturating_sub(3)).step_by(4) {
                    let word = u32::from_le_bytes(
                        data[i..i + 4].try_into().unwrap_or([0; 4]),
                    );
                    if (word & 0xFE000000) != 0xFA000000 {
                        continue;
                    }
                    let imm24 = word & 0x00FFFFFF;
                    let h = (word >> 24) & 1;
                    let off_signed = if imm24 & 0x00800000 != 0 {
                        ((imm24 | 0xFF000000) as i32) << 2
                    } else {
                        (imm24 as i32) << 2
                    };
                    let target = (base as i64
                        + i as i64
                        + 8
                        + off_signed as i64
                        + ((h << 1) as i64)) as u64;
                    let canon = target & !1;
                    if any_contains(segments, canon) {
                        found.insert(target | 1);
                    }
                }
                // Thumb-2 BL/BLX pairs.
                for i in (0..data.len().saturating_sub(3)).step_by(2) {
                    let hw1 = u16::from_le_bytes([data[i], data[i + 1]]) as u32;
                    let hw2 = u16::from_le_bytes([data[i + 2], data[i + 3]]) as u32;
                    if (hw1 & 0xF800) != 0xF000 {
                        continue;
                    }
                    let is_bl = (hw2 & 0xD000) == 0xD000;
                    let is_blx = (hw2 & 0xD000) == 0xC000;
                    if !is_bl && !is_blx {
                        continue;
                    }
                    let s = (hw1 >> 10) & 1;
                    let j1 = (hw2 >> 13) & 1;
                    let j2 = (hw2 >> 11) & 1;
                    let i1 = (!(j1 ^ s)) & 1;
                    let i2 = (!(j2 ^ s)) & 1;
                    let imm10 = hw1 & 0x3FF;
                    let imm11 = hw2 & 0x7FF;
                    let mut offset: i32 = ((i1 << 23)
                        | (i2 << 22)
                        | (imm10 << 12)
                        | (imm11 << 1))
                        as i32;
                    if s != 0 {
                        offset |= 0xFF00_0000u32 as i32;
                    }
                    let pc = base as i64 + i as i64 + 4;
                    let raw_target = (pc + offset as i64) as u64;
                    let target = if is_blx {
                        raw_target & !0x3
                    } else {
                        raw_target | 1
                    };
                    let canon = target & !1;
                    if any_contains(segments, canon) {
                        found.insert(target);
                    }
                }
            }
            Architecture::X86_64 | Architecture::X86_32 => {
                for i in 0..data.len().saturating_sub(5) {
                    if data[i] == 0xE8 {
                        let rel =
                            i32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap_or([0; 4]));
                        let target = (base as i64 + i as i64 + 5 + rel as i64) as u64;
                        if any_contains(segments, target) {
                            found.insert(target);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut symbols: Vec<(u64, String)> = found
        .iter()
        .filter_map(|&addr| {
            let canon = addr & !1;
            let (seg, off) = segment_for(segments, canon)?;
            if !scanable(seg) {
                return None;
            }
            if matches!(arch, Architecture::ARM32) {
                let want_thumb = (addr & 1) == 1;
                let arm_ok = !want_thumb && is_arm_prologue_at(&seg.data, off);
                let thumb_ok = want_thumb && is_thumb_prologue_at(&seg.data, off);
                let resolved = if arm_ok {
                    Some(canon)
                } else if thumb_ok {
                    Some(canon | 1)
                } else if is_arm_prologue_at(&seg.data, off) {
                    Some(canon)
                } else if is_thumb_prologue_at(&seg.data, off) {
                    Some(canon | 1)
                } else {
                    None
                }?;
                Some((resolved, format!("FUN_{:08x}", resolved)))
            } else {
                Some((addr, format!("FUN_{:08x}", addr)))
            }
        })
        .collect();
    symbols.sort_by_key(|(a, _)| *a);
    symbols.dedup_by_key(|(a, _)| *a);
    symbols
}

fn decode_in_segment(
    arch: Architecture,
    seg: &RawSegment,
    addr: u64,
    next_func: Option<u64>,
    dec: &mut rsleigh_api::Decoder,
) -> Vec<(u64, Instruction)> {
    let thumb = matches!(arch, Architecture::ARM32) && (addr & 1) == 1;
    let canonical = if thumb { addr & !1 } else { addr };
    if canonical < seg.load_addr || canonical >= seg.end_addr() {
        return Vec::new();
    }
    let off = (canonical - seg.load_addr) as usize;
    if matches!(arch, Architecture::ARM32) {
        dec.set_arm_thumb(thumb);
    }
    let max = 4096.min(seg.data.len().saturating_sub(off));
    if max < 4 {
        return Vec::new();
    }
    let bytes = &seg.data[off..off + max];
    let default_next = canonical + max as u64;
    let next = next_func.unwrap_or(default_next).min(default_next);
    let decode_max = (next.saturating_sub(canonical) as usize).min(max);
    let step = if thumb { 2 } else { 4 };
    let mut pos = 0;
    let mut insts = Vec::new();
    while pos < decode_max {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dec.decode(&bytes[pos..], canonical + pos as u64)
        })) {
            Ok(Ok(inst)) => {
                let l = inst.len as usize;
                if l == 0 {
                    pos += step;
                    continue;
                }
                insts.push((canonical + pos as u64, inst));
                pos += l;
            }
            Ok(Err(_)) | Err(_) => {
                pos += step;
            }
        }
    }
    insts
}

fn next_within_segment(
    symbols: &[(u64, String)],
    seg: &RawSegment,
    canonical: u64,
    max: usize,
) -> u64 {
    symbols
        .iter()
        .filter(|(a, _)| {
            let c = *a & !1;
            c > canonical && c >= seg.load_addr && c < seg.end_addr()
        })
        .map(|(a, _)| *a & !1)
        .min()
        .unwrap_or(canonical + max as u64)
}

fn diagnostics_json(found: &[rsleigh_decompile::ir::Diagnostic]) -> Vec<Value> {
    rsleigh_decompile::unresolved_control_flow(found)
        .into_iter()
        .map(|d| {
            json!({
                "stage": "decompile",
                "code": "unresolved_control_flow",
                "address": d.addr.map(|a| format!("0x{a:x}")),
                "message": d.detail
            })
        })
        .collect()
}

fn extract_calls_strings(output: &str) -> (Vec<String>, Vec<String>) {
    let mut calls = Vec::new();
    let mut strings = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if t.contains('(')
            && t.contains(')')
            && !t.starts_with("//")
            && !t.starts_with("if ")
            && !t.starts_with("while ")
            && !t.starts_with("for ")
            && !t.contains(" = ")
        {
            if let Some(paren) = t.find('(') {
                let callee = t[..paren].trim().trim_start_matches("return ");
                if !callee.is_empty()
                    && !callee.contains(' ')
                    && callee.len() < 40
                    && !calls.contains(&callee.to_string())
                {
                    calls.push(callee.to_string());
                }
            }
        }
        if let Some(eq) = t.find(" = ") {
            let rhs = &t[eq + 3..];
            if let Some(paren) = rhs.find('(') {
                let callee = rhs[..paren].trim();
                if !callee.is_empty()
                    && !callee.starts_with('*')
                    && !callee.starts_with('(')
                    && !callee.contains(' ')
                    && callee.len() < 40
                    && !calls.contains(&callee.to_string())
                {
                    calls.push(callee.to_string());
                }
            }
        }
        if let Some(q1) = t.find('"') {
            if let Some(q2) = t[q1 + 1..].find('"') {
                let s = &t[q1 + 1..q1 + 1 + q2];
                if s.len() >= 3 && s.len() <= 40 && !strings.contains(&s.to_string()) {
                    strings.push(s.to_string());
                }
            }
        }
    }
    (calls, strings)
}

fn parse_hex_addr(s: &str) -> Option<u64> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(stripped, 16).ok()
}

pub(crate) fn run_raw_segments(
    arch: Architecture,
    segments: &[RawSegment],
    args: &[String],
    all_mode: bool,
) {
    if segments.len() == 1 {
        let seg = &segments[0];
        eprintln!(
            "Architecture: {:?} (raw binary, base=0x{:x}, size={})",
            arch,
            seg.load_addr,
            seg.data.len()
        );
    } else {
        let total: usize = segments.iter().map(|s| s.data.len()).sum();
        eprintln!(
            "Architecture: {:?} (raw segmented, {} segments, size={})",
            arch,
            segments.len(),
            total
        );
        for seg in segments {
            eprintln!(
                "  segment {} kind={} base=0x{:x} size={}",
                seg.name,
                seg.kind,
                seg.load_addr,
                seg.data.len()
            );
        }
    }

    let json_output = args.iter().any(|a| a == "--json");
    let disasm_mode = args.iter().any(|a| a == "--disasm");
    let max_instructions = args
        .iter()
        .position(|a| a == "--max-instructions")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(2048);

    let mut symbols = discover_symbols(arch, segments);
    let mut dec = rsleigh_api::Decoder::new(arch);

    let skip_values: std::collections::HashSet<usize> = {
        let mut s = std::collections::HashSet::new();
        for (i, a) in args.iter().enumerate() {
            if a == "--raw"
                || a == "--base"
                || a == "--layout"
                || a == "--segments-file"
                || a == "--segment"
                || a == "--max-instructions"
                || a == "--max-hits"
                || a == "--max-functions"
            {
                s.insert(i);
                s.insert(i + 1);
            }
            if a == "--all" || a == "--json" || a == "--disasm" || a == "--sigs" {
                s.insert(i);
            }
        }
        s
    };
    let func_args: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| *i >= 2 && !a.starts_with("--") && !skip_values.contains(i))
        .map(|(_, a)| a.as_str())
        .collect();

    // Explicit hex addresses can select a parity (Thumb bit) that differs from
    // a discovered symbol at the same canonical address; remember those.
    let mut explicit_requested: Vec<u64> = Vec::new();
    for &arg in &func_args {
        if let Some(addr) = parse_hex_addr(arg) {
            let canon = addr & !1;
            if !any_contains(segments, canon) {
                continue;
            }
            explicit_requested.push(addr);
            if !symbols.iter().any(|(a, _)| *a == addr) {
                symbols.push((addr, format!("FUN_{:08x}", addr)));
            }
        }
    }
    symbols.sort_by_key(|(a, _)| *a);
    symbols.dedup_by_key(|(a, _)| *a);

    if func_args.is_empty() && !all_mode {
        if json_output {
            let functions: Vec<Value> = symbols
                .iter()
                .map(|(addr, name)| {
                    json!({
                        "address": format!("0x{:x}", addr),
                        "name": name,
                    })
                })
                .collect();
            let segs: Vec<Value> = segments
                .iter()
                .map(|seg| {
                    json!({
                        "name": seg.name,
                        "kind": seg.kind,
                        "load_addr": format!("0x{:x}", seg.load_addr),
                        "size": seg.data.len(),
                    })
                })
                .collect();
            let payload = json!({
                "schema": "rsleigh.raw-functions/v1",
                "arch": format!("{:?}", arch),
                "segments": segs,
                "function_count": functions.len(),
                "functions": functions,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
            );
            return;
        }
        eprintln!("{} functions:", symbols.len());
        for (addr, name) in &symbols {
            println!("  0x{:08x}  {}", addr, name);
        }
        return;
    }

    let to_decompile: Vec<(u64, String)> = if all_mode {
        symbols.iter().cloned().collect()
    } else {
        let mut selected: Vec<(u64, String)> = Vec::new();
        for &arg in &func_args {
            if let Some(want) = parse_hex_addr(arg) {
                // Prefer the exact parity requested; otherwise the discovered
                // symbol at that canonical address.
                if let Some((addr, name)) = symbols.iter().find(|(a, _)| *a == want) {
                    if !selected.iter().any(|(a, _)| *a == *addr) {
                        selected.push((*addr, name.clone()));
                    }
                } else if let Some((addr, name)) =
                    symbols.iter().find(|(a, _)| (*a & !1) == (want & !1))
                {
                    let chosen = if (*addr & 1) == (want & 1) {
                        (*addr, name.clone())
                    } else {
                        (want, format!("FUN_{:08x}", want))
                    };
                    if !selected.iter().any(|(a, _)| (*a & !1) == (want & !1)) {
                        selected.push(chosen);
                    }
                } else if !selected.iter().any(|(a, _)| (*a & !1) == (want & !1)) {
                    selected.push((want, format!("FUN_{:08x}", want)));
                }
            } else if let Some((addr, name)) = symbols
                .iter()
                .find(|(_, n)| n == arg)
                .map(|(a, n)| (*a, n.clone()))
            {
                if !selected.iter().any(|(a, _)| *a == addr) {
                    selected.push((addr, name));
                }
            }
        }
        selected
    };
    let path = Path::new("raw.bin");

    if disasm_mode {
        let mut function_entries: Vec<Value> = Vec::new();
        for (addr, name) in &to_decompile {
            let thumb = matches!(arch, Architecture::ARM32) && (*addr & 1) == 1;
            let canonical_addr = if thumb { *addr & !1 } else { *addr };
            let Some((seg, _)) = segment_for(segments, canonical_addr) else {
                continue;
            };
            let max = 4096.min(
                seg.data
                    .len()
                    .saturating_sub((canonical_addr - seg.load_addr) as usize),
            );
            if max < 4 {
                continue;
            }
            let next_func = next_within_segment(&symbols, seg, canonical_addr, max);
            let mut insts = decode_in_segment(arch, seg, *addr, Some(next_func), &mut dec);
            if insts.len() > max_instructions {
                insts.truncate(max_instructions);
            }
            if json_output {
                let entries: Vec<Value> = insts
                    .iter()
                    .map(|(a, inst)| {
                        json!({
                            "address": format!("0x{:x}", a),
                            "disassembly": inst.disassembly,
                            "length": inst.len,
                            "pcode_ops": inst.ops.len(),
                        })
                    })
                    .collect();
                function_entries.push(json!({
                    "function": name,
                    "address": format!("0x{:x}", addr),
                    "instructions": entries,
                }));
            } else {
                println!("=== {} (0x{:x}) ===", name, addr);
                for (a, inst) in &insts {
                    println!("  0x{:08x}  {}", a, inst.disassembly);
                }
            }
        }
        if json_output {
            let payload = json!({
                "schema": "rsleigh.raw-disasm/v1",
                "arch": format!("{:?}", arch),
                "functions": function_entries,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
            );
        }
        return;
    }

    if json_output {
        let mut function_entries: Vec<Value> = Vec::new();
        for (addr, name) in &to_decompile {
            let thumb = matches!(arch, Architecture::ARM32) && (*addr & 1) == 1;
            let canonical_addr = if thumb { *addr & !1 } else { *addr };
            let Some((seg, _)) = segment_for(segments, canonical_addr) else {
                continue;
            };
            let max = 4096.min(
                seg.data
                    .len()
                    .saturating_sub((canonical_addr - seg.load_addr) as usize),
            );
            if max < 4 {
                continue;
            }
            let next_func = next_within_segment(&symbols, seg, canonical_addr, max);
            let insts = decode_in_segment(arch, seg, *addr, Some(next_func), &mut dec);
            let size: u64 = insts.iter().map(|(_, i)| i.len).sum();
            if insts.is_empty() {
                function_entries.push(json!({
                    "name": name,
                    "address": format!("0x{:x}", addr),
                    "size": 0,
                    "params": 0,
                    "return_type": "void",
                    "calls": [],
                    "strings": [],
                    "complexity": 0,
                    "pseudocode": "// no instructions\n",
                    "status": "failed",
                    "diagnostics": [],
                }));
                continue;
            }
            let (output, found) = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || {
                    rsleigh_decompile::decompile_with_diagnostics(
                        arch,
                        &insts,
                        Some(&seg.data),
                        Some(path),
                    )
                },
            )) {
                Ok((out, diags)) => (maybe_annotate_crypto(out), diags),
                Err(_) => {
                    function_entries.push(json!({
                        "name": name,
                        "address": format!("0x{:x}", addr),
                        "size": size,
                        "params": 0,
                        "return_type": "void",
                        "calls": [],
                        "strings": [],
                        "complexity": 0,
                        "pseudocode": "// decompiler panicked\n",
                        "status": "failed",
                        "diagnostics": [],
                    }));
                    continue;
                }
            };
            let (calls, strings) = extract_calls_strings(&output);
            let return_type = rsleigh_decompile::signature_line(&output)
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("void");
            let params = rsleigh_decompile::signature_line(&output)
                .map(|l| l.matches("param_").count())
                .unwrap_or(0);
            let line_count = output.lines().filter(|l| !l.trim().is_empty()).count();
            let diagnostics = diagnostics_json(&found);
            let status = if diagnostics.is_empty() { "ok" } else { "partial" };
            function_entries.push(json!({
                "name": name,
                "address": format!("0x{:x}", addr),
                "size": size,
                "params": params,
                "return_type": return_type,
                "calls": calls,
                "strings": strings,
                "complexity": line_count,
                "pseudocode": output,
                "status": status,
                "diagnostics": diagnostics,
            }));
        }
        let payload = json!({
            "schema": "rsleigh.raw-decompile/v1",
            "arch": format!("{:?}", arch),
            "function_count": function_entries.len(),
            "functions": function_entries,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    for (addr, name) in &to_decompile {
        let thumb = matches!(arch, Architecture::ARM32) && (*addr & 1) == 1;
        let canonical_addr = if thumb { *addr & !1 } else { *addr };
        let Some((seg, _)) = segment_for(segments, canonical_addr) else {
            continue;
        };
        let max = 4096.min(
            seg.data
                .len()
                .saturating_sub((canonical_addr - seg.load_addr) as usize),
        );
        if max < 4 {
            continue;
        }
        let next_func = next_within_segment(&symbols, seg, canonical_addr, max);
        let insts = decode_in_segment(arch, seg, *addr, Some(next_func), &mut dec);
        if !insts.is_empty() {
            let output = maybe_annotate_crypto(rsleigh_decompile::decompile_with_binary(
                arch,
                &insts,
                Some(&seg.data),
                Some(path),
            ));
            if !output.trim().is_empty() {
                println!("// {}", name);
                println!("{}", output);
            }
        }
    }
}

pub(crate) fn run_summary_raw(arch: Architecture, segments: &[RawSegment], args: &[String]) {
    let all_symbols = discover_symbols(arch, segments);
    let limit = raw_function_limit(args);
    let symbols = bounded_symbols(&all_symbols, limit, "summary");
    eprintln!("{} functions in segmented raw image", symbols.len());
    println!(
        "{:<14} {:<25} {:<40} {}",
        "Address", "Name", "Calls", "Strings/Patterns"
    );
    println!("{}", "-".repeat(100));
    let mut dec = rsleigh_api::Decoder::new(arch);
    let path = Path::new("raw.bin");

    for (func_addr, func_name) in &symbols {
        let thumb = matches!(arch, Architecture::ARM32) && (*func_addr & 1) == 1;
        let canonical = if thumb { *func_addr & !1 } else { *func_addr };
        let Some((seg, _)) = segment_for(segments, canonical) else {
            continue;
        };
        let max =
            4096.min(seg.data.len().saturating_sub((canonical - seg.load_addr) as usize));
        if max < 4 {
            continue;
        }
        let next_func = next_within_segment(&symbols, seg, canonical, max);
        let insts = decode_in_segment(arch, seg, *func_addr, Some(next_func), &mut dec);
        if insts.is_empty() {
            continue;
        }
        let output = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rsleigh_decompile::decompile_with_binary(arch, &insts, Some(&seg.data), Some(path))
        })) {
            Ok(o) => o,
            Err(_) => continue,
        };

        let mut calls = Vec::new();
        let mut strings = Vec::new();
        let mut patterns = Vec::new();
        for line in output.lines() {
            let t = line.trim();
            if t.contains('(')
                && t.contains(')')
                && !t.starts_with("//")
                && !t.starts_with("if ")
                && !t.starts_with("while ")
                && !t.starts_with("for ")
                && !t.contains(" = ")
            {
                if let Some(paren) = t.find('(') {
                    let callee = t[..paren].trim().trim_start_matches("return ");
                    if !callee.is_empty() && !callee.contains(' ') && callee.len() < 40 {
                        calls.push(callee.to_string());
                    }
                }
            }
            if let Some(eq) = t.find(" = ") {
                let rhs = &t[eq + 3..];
                if let Some(paren) = rhs.find('(') {
                    let callee = rhs[..paren].trim();
                    if !callee.is_empty()
                        && !callee.starts_with('*')
                        && !callee.starts_with('(')
                        && !callee.contains(' ')
                        && callee.len() < 40
                        && !calls.contains(&callee.to_string())
                    {
                        calls.push(callee.to_string());
                    }
                }
            }
            if let Some(q1) = t.find('"') {
                if let Some(q2) = t[q1 + 1..].find('"') {
                    let s = &t[q1 + 1..q1 + 1 + q2];
                    if s.len() >= 3 && s.len() <= 40 && !strings.contains(&s.to_string()) {
                        strings.push(s.to_string());
                    }
                }
            }
        }
        if output.contains("XOR") || output.contains("^ 0x") {
            patterns.push("xor");
        }
        if output.contains("AES") || output.contains("SHA") || output.contains("CRC32") {
            patterns.push("crypto");
        }
        if output.contains("TAINT") {
            patterns.push("taint");
        }
        if output.contains("stack cookie") {
            patterns.push("canary");
        }
        if output.contains("VirtualAlloc") || output.contains("mmap") {
            patterns.push("alloc");
        }
        if output.contains("recv") || output.contains("send") || output.contains("socket") {
            patterns.push("network");
        }
        if output.contains("RegSetValue") || output.contains("RegCreateKey") {
            patterns.push("registry");
        }
        if output.contains("CreateFile") || output.contains("fopen") {
            patterns.push("file");
        }
        if output.contains("system(") || output.contains("exec(") || output.contains("popen(") {
            patterns.push("exec");
        }

        let calls_str = if calls.len() > 3 {
            format!("{}, +{} more", calls[..3].join(", "), calls.len() - 3)
        } else {
            calls.join(", ")
        };
        let mut info_parts = Vec::new();
        if !strings.is_empty() {
            let s = if strings.len() > 2 {
                format!("\"{}\" +{}", strings[0], strings.len() - 1)
            } else {
                strings
                    .iter()
                    .map(|s| format!("\"{}\"", s))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            info_parts.push(s);
        }
        if !patterns.is_empty() {
            info_parts.push(format!("[{}]", patterns.join(",")));
        }
        println!(
            "0x{:012x} {:<25} {:<40} {}",
            func_addr,
            func_name,
            calls_str,
            info_parts.join(" ")
        );
    }
}

pub(crate) fn run_vulnscan_raw(
    binary_path: &str,
    arch: Architecture,
    segments: &[RawSegment],
    findings_ndjson: bool,
    max_functions: usize,
    addresses: &[u64],
) {
    let all_symbols = discover_symbols(arch, segments);
    let symbols = if addresses.is_empty() {
        bounded_symbols(&all_symbols, max_functions.max(1), "vulnscan")
    } else {
        // Resolve requested addresses to enclosing discovered functions
        // (nearest symbol start <= address within the same segment, or the
        // exact address if no symbol precedes it), then bound the work.
        let mut requested: Vec<(u64, String)> = Vec::new();
        for &want in addresses {
            let canon = want & !1;
            if !any_contains(segments, canon) {
                continue;
            }
            let target = all_symbols
                .iter()
                .filter(|(a, _)| {
                    let c = *a & !1;
                    c <= canon && segment_for(segments, c).map(|(s, _)| s.contains(canon)).unwrap_or(false)
                })
                .max_by_key(|(a, _)| *a & !1)
                .cloned()
                .unwrap_or_else(|| (want, format!("FUN_{:08x}", want)));
            if !requested.iter().any(|(a, _)| (*a & !1) == (target.0 & !1)) {
                requested.push(target);
            }
        }
        requested.sort_by_key(|(a, _)| *a);
        bounded_symbols(&requested, max_functions.max(1), "vulnscan")
    };
    let path = Path::new(binary_path);
    let mut dec = rsleigh_api::Decoder::new(arch);
    if !findings_ndjson {
        eprintln!(
            "Scanning {} functions for vulnerability patterns...",
            symbols.len()
        );
    }
    let mut findings: Vec<(
        String,
        u64,
        String,
        String,
        String,
        rsleigh_decompile::finding::FindingConfidence,
        rsleigh_decompile::finding::FindingStage,
    )> = Vec::new();

    for (func_addr, func_name) in &symbols {
        let thumb = matches!(arch, Architecture::ARM32) && (*func_addr & 1) == 1;
        let canonical = if thumb { *func_addr & !1 } else { *func_addr };
        let Some((seg, _)) = segment_for(segments, canonical) else {
            continue;
        };
        let max =
            4096.min(seg.data.len().saturating_sub((canonical - seg.load_addr) as usize));
        if max < 4 {
            continue;
        }
        let next_func = next_within_segment(&symbols, seg, canonical, max);
        let insts = decode_in_segment(arch, seg, *func_addr, Some(next_func), &mut dec);
        if insts.is_empty() {
            continue;
        }
        let output = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rsleigh_decompile::decompile_with_binary(arch, &insts, Some(&seg.data), Some(path))
        })) {
            Ok(o) => o,
            Err(_) => continue,
        };
        for &(pattern, severity, description) in VULN_PATTERNS {
            if output.contains(pattern) {
                let context = output
                    .lines()
                    .find(|l| l.contains(pattern))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let context = if context.len() > 70 {
                    format!("{}...", &context[..70])
                } else {
                    context
                };
                findings.push((
                    severity.to_string(),
                    *func_addr,
                    func_name.clone(),
                    description.to_string(),
                    context,
                    rsleigh_decompile::finding::FindingConfidence::Pattern,
                    rsleigh_decompile::finding::FindingStage::Decompile,
                ));
            }
        }
        let has_cookie = output.contains("stack cookie")
            || output.contains("__security_check_cookie")
            || output.contains("__stack_chk_fail");
        let line_count = output.lines().filter(|l| !l.trim().is_empty()).count();
        if line_count > 20 && !has_cookie {
            findings.push((
                "INFO".to_string(),
                *func_addr,
                func_name.clone(),
                "missing stack cookie in large function".to_string(),
                String::new(),
                rsleigh_decompile::finding::FindingConfidence::Heuristic,
                rsleigh_decompile::finding::FindingStage::Decompile,
            ));
        }
    }

    let sec_list: Vec<(String, &[u8], u64)> = segments
        .iter()
        .map(|seg| (seg.name.clone(), seg.data.as_slice(), seg.load_addr))
        .collect();
    let sec_findings = rsleigh_decompile::analysis::scan_section_anomalies(&sec_list, None);
    for f in sec_findings {
        findings.push((
            f.severity,
            f.address,
            f.function,
            f.description,
            f.context,
            rsleigh_decompile::finding::FindingConfidence::Heuristic,
            rsleigh_decompile::finding::FindingStage::File,
        ));
    }

    let severity_order = |s: &str| match s {
        "CRIT" => 0,
        "HIGH" => 1,
        "MED" => 2,
        "LOW" => 3,
        _ => 4,
    };
    findings.sort_by(|a, b| severity_order(&a.0).cmp(&severity_order(&b.0)));

    if findings_ndjson {
        for (severity, addr, name, vuln, context, confidence, stage) in &findings {
            let mut record = rsleigh_decompile::finding::FindingRecord::new(
                "vulnerability.pattern",
                "vulnscan",
                *confidence,
                *stage,
                vuln.clone(),
            )
            .with_evidence(serde_json::json!({
                "binary": binary_path,
                "context": context,
            }));
            record.severity = Some(severity.clone());
            record.function = Some(name.clone());
            record.address = Some(format!("0x{:x}", addr));
            println!("{}", serde_json::to_string(&record).unwrap());
        }
        return;
    }

    println!(
        "=== Vulnerability Scan: {} ({} functions) ===",
        binary_path,
        symbols.len()
    );
    println!();
    let crit = findings.iter().filter(|f| f.0 == "CRIT").count();
    let high = findings.iter().filter(|f| f.0 == "HIGH").count();
    let med = findings.iter().filter(|f| f.0 == "MED").count();
    let low = findings.iter().filter(|f| f.0 == "LOW").count();
    println!(
        "Summary: {} CRIT, {} HIGH, {} MED, {} LOW ({} total findings)",
        crit,
        high,
        med,
        low,
        findings.len()
    );
    println!();
    for (severity, addr, name, vuln, context, _, _) in &findings {
        let color = match severity.as_str() {
            "CRIT" => "\x1b[91m",
            "HIGH" => "\x1b[31m",
            "MED" => "\x1b[33m",
            "LOW" => "\x1b[36m",
            _ => "\x1b[37m",
        };
        println!(
            "  {}{:<4}\x1b[0m  0x{:012x}  {:<25} {}",
            color, severity, addr, name, vuln
        );
        if !context.is_empty() {
            println!("        {}", context);
        }
    }
}

fn is_scannable_segment(seg: &RawSegment) -> bool {
    !matches!(seg.kind.as_str(), "toc" | "metadata" | "nv")
}

/// Extract printable ASCII runs from a raw byte slice.
fn printable_runs(data: &[u8], min_len: usize) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for &b in data {
        if (0x20..0x7f).contains(&b) || b == b'\t' {
            current.push(b);
        } else {
            if current.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&current) {
                    runs.push(s.to_string());
                }
            }
            current.clear();
        }
    }
    if current.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&current) {
            runs.push(s.to_string());
        }
    }
    runs
}

/// Raw-mode `--ioc [--json|--findings-ndjson]`: extract domain/URL/IP/email/path-like
/// strings from all scannable segments. JSON output shape mirrors the native IOC JSON;
/// `--findings-ndjson` emits the same `rsleigh.finding/v1` records as native mode.
pub(crate) fn run_ioc_raw(
    arch: Architecture,
    segments: &[RawSegment],
    json_output: bool,
    findings_ndjson: bool,
) {
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut emails: BTreeSet<String> = BTreeSet::new();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    const TLDS: &[&str] = &[
        "com", "net", "org", "io", "co", "ru", "cn", "tk", "ml", "ga", "cf", "xyz",
        "info", "biz", "top", "online", "site", "pro", "dev", "app", "gov", "edu",
        "mil", "uk", "de", "fr", "jp", "br", "in", "us", "ws", "to", "cc", "su",
        "icu", "club", "host", "live", "fun", "shop", "local", "arpa",
    ];
    let valid_ipv4 = |s: &str| -> bool {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 4 {
            return false;
        }
        let mut zeros = 0;
        for part in &parts {
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            let Ok(n) = part.parse::<u16>() else {
                return false;
            };
            if n > 255 {
                return false;
            }
            if n == 0 {
                zeros += 1;
            }
        }
        zeros < 2
    };
    let valid_host = |host: &str| -> bool {
        if host.len() < 4 || host.len() > 253 || !host.contains('.') {
            return false;
        }
        let lower = host.to_ascii_lowercase();
        if lower.ends_with(".dll")
            || lower.ends_with(".exe")
            || lower.ends_with(".sys")
            || lower.ends_with(".so")
            || lower.ends_with(".bin")
        {
            return false;
        }
        let tld = lower.rsplit('.').next().unwrap_or("");
        TLDS.iter().any(|t| *t == tld)
    };

    for seg in segments {
        if !is_scannable_segment(seg) {
            continue;
        }
        let data_limit = seg.data.len().min(8 * 1024 * 1024);
        for text in printable_runs(&seg.data[..data_limit], 4) {
            for token in text.split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>' | '{' | '}' | '|' | '\\' | '[' | ']')
            }) {
                // Keep a leading '/' so absolute paths survive tokenisation; trim only
                // trailing punctuation and leading non-slash punctuation.
                let token = token.trim_start_matches(|c: char| {
                    matches!(c, '.' | ':' | '!' | '?' | '@' | '=' | '&' | '#' | '%' | '+')
                });
                let token = token.trim_end_matches(|c: char| {
                    matches!(
                        c,
                        '.' | ':' | '!' | '?' | '@' | '=' | '&' | '#' | '%' | '+' | '/'
                    )
                });
                if token.len() < 4 {
                    continue;
                }
                let lower = token.to_ascii_lowercase();
                if (lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://"))
                    && lower.len() >= 10
                {
                    if urls.len() < 200 {
                        urls.insert(token.to_string());
                    }
                    continue;
                }
                if let Some(at) = token.find('@') {
                    let local = &token[..at];
                    let host = &token[at + 1..];
                    if !local.is_empty() && local.len() <= 64 && valid_host(host) {
                        if emails.len() < 200 {
                            emails.insert(token.to_string());
                        }
                        continue;
                    }
                }
                if token.starts_with('/')
                    && token.len() <= 200
                    && token.len() >= 5
                    && token.bytes().all(|b| {
                        (0x21..0x7f).contains(&b) && !matches!(b, b'*' | b'?' | b'"' | b'<')
                    })
                    && token.matches('/').count() >= 2
                {
                    if !token.contains("//") && paths.len() < 200 {
                        paths.insert(token.to_string());
                    }
                    continue;
                }
                if valid_ipv4(token) {
                    if ips.len() < 200 {
                        ips.insert(token.to_string());
                    }
                    continue;
                }
                if valid_host(token) {
                    if domains.len() < 300 {
                        domains.insert(lower);
                    }
                }
            }
        }
    }

    if findings_ndjson {
        for (category, values) in [
            ("url", &urls),
            ("ipv4", &ips),
            ("domain", &domains),
            ("path", &paths),
            ("email", &emails),
        ] {
            for value in values {
                let record = rsleigh_decompile::finding::FindingRecord::new(
                    format!("ioc.{category}"),
                    "ioc",
                    rsleigh_decompile::finding::FindingConfidence::Pattern,
                    rsleigh_decompile::finding::FindingStage::File,
                    format!("{category}: {value}"),
                )
                .with_evidence(json!({
                    "binary": "raw",
                    "arch": format!("{:?}", arch),
                    "value": value,
                }));
                println!("{}", serde_json::to_string(&record).unwrap());
            }
        }
        return;
    }

    if json_output {
        let payload = json!({
            "binary": "raw",
            "arch": format!("{:?}", arch),
            "domains": domains,
            "urls": urls,
            "ips": ips,
            "emails": emails,
            "paths": paths,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }
    println!("=== IOC strings (raw {:?}) ===", arch);
    for (label, set) in [
        ("urls", &urls),
        ("domains", &domains),
        ("ips", &ips),
        ("emails", &emails),
        ("paths", &paths),
    ] {
        println!("{} ({}):", label, set.len());
        for value in set {
            println!("  {}", value);
        }
    }
}

/// Raw-mode `--xor-strings [--json]`: brute-force single-byte XOR decoding over
/// bounded prefixes of the scannable segments. Keeps the same JSON entry shape
/// (`key`, `offset`, `text`) as the native implementation.
pub(crate) fn run_xor_strings_raw(
    arch: Architecture,
    segments: &[RawSegment],
    json_output: bool,
) {
    const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
    const MAX_HITS: usize = 200;
    let mut decoded: Vec<(String, String, String, String)> = Vec::new();
    let mut remaining = MAX_SCAN_BYTES;
    for seg in segments {
        if !is_scannable_segment(seg) || remaining == 0 {
            continue;
        }
        let take = seg.data.len().min(remaining);
        remaining -= take;
        let hits = rsleigh_decompile::xor_strings::brute_decode(&seg.data[..take], 8);
        for hit in hits {
            if decoded.len() >= MAX_HITS {
                break;
            }
            decoded.push((
                seg.name.clone(),
                format!("0x{}", hit.key_hex()),
                format!("{:#x}", seg.load_addr + hit.offset as u64),
                hit.text,
            ));
        }
        if decoded.len() >= MAX_HITS {
            break;
        }
    }
    if json_output {
        let entries: Vec<Value> = decoded
            .iter()
            .map(|(segment, key, offset, text)| {
                json!({
                    "segment": segment,
                    "key": key,
                    "offset": offset,
                    "text": text,
                })
            })
            .collect();
        let payload = json!({
            "binary": "raw",
            "arch": format!("{:?}", arch),
            "decoded": entries,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }
    println!("=== XOR-decoded strings (raw {:?}) ===", arch);
    if decoded.is_empty() {
        println!("\n(no decoded strings)");
        return;
    }
    for (segment, key, offset, text) in &decoded {
        println!("  [{}] key {} @ {}  {}", segment, key, offset, text);
    }
}
