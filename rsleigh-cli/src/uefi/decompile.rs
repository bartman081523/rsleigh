//! UEFI extraction and native `rsleigh` disassembly + decompilation pipeline.
//!
//! Adapted from REA's `decompile_uefi_firmware` (`ML6/rea`, MIT License), replacing
//! external Ghidra/llvm-objdump shells with native `rsleigh-api` + `rsleigh-decompile`.

use super::{
    classify_phase, is_efi_executable, machine_name, parse_te_image, scan_firmware, sha256_hex,
    DecodedImageModule,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct UefiFilter {
    pub phase: Option<String>,
    pub match_query: Option<String>,
    pub limit: usize,
    pub include_decompile: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedArtifact {
    pub kind: &'static str,
    pub relative_path: String,
    pub size: usize,
    pub sha256: String,
    pub logical_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractReport {
    pub image_sha256: String,
    pub output_directory: String,
    pub total_volumes: usize,
    pub total_modules: usize,
    pub artifacts_written: usize,
    pub artifacts: Vec<ExtractedArtifact>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompiledModuleRecord {
    pub guid: String,
    pub name: String,
    pub phase: String,
    pub ffs_type: String,
    pub container: String,
    pub arch: String,
    pub functions_discovered: usize,
    pub functions_decompiled: usize,
    pub instructions_decoded: usize,
    pub c_file: String,
    pub h_file: String,
    pub asm_file: String,
    pub efi_file: String,
    pub logical_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompileReport {
    pub image_sha256: String,
    pub output_directory: String,
    pub modules_found: usize,
    pub modules_processed: usize,
    pub phase_counts: HashMap<String, usize>,
    pub modules: Vec<DecompiledModuleRecord>,
    pub manifest_file: String,
    pub index_file: String,
    pub limitations: Vec<String>,
}

pub fn sanitize_component(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out == "." || out == ".." {
        out = "module".to_string();
    }
    out
}

fn filter_modules(
    mut candidates: Vec<DecodedImageModule>,
    phase: Option<&str>,
    query: Option<&str>,
) -> Vec<DecodedImageModule> {
    let phase_norm = phase.map(|p| p.to_ascii_uppercase());
    let needle = query.map(|q| q.to_ascii_lowercase());
    candidates.retain(|m| {
        if let Some(ref p) = phase_norm {
            if p != "ALL" && m.phase != p {
                return false;
            }
        }
        if let Some(ref q) = needle {
            if !m.name.to_ascii_lowercase().contains(q)
                && !m.guid.to_ascii_lowercase().contains(q)
                && !m.logical_path.to_ascii_lowercase().contains(q)
            {
                return false;
            }
        }
        true
    });
    candidates
}

fn collect_modules_or_standalone(
    data: &[u8],
    path_hint: Option<&str>,
    filter: &UefiFilter,
) -> (super::FirmwareScan, Vec<DecodedImageModule>) {
    let scan = scan_firmware(data);
    let mut candidates = scan.executable_modules.clone();
    if candidates.is_empty() && is_efi_executable(data) {
        let fallback_name = path_hint
            .and_then(|p| Path::new(p).file_stem())
            .and_then(|s| s.to_str())
            .unwrap_or("StandaloneEfi")
            .to_string();
        let sec_type = if parse_te_image(data).is_some() {
            0x12
        } else {
            0x10
        };
        candidates.push(DecodedImageModule {
            guid: "00000000-0000-0000-0000-000000000000".to_string(),
            phase: classify_phase(0x07, &fallback_name),
            name: fallback_name,
            ffs_type: "STANDALONE",
            section_type: sec_type,
            logical_path: "standalone".to_string(),
            bytes: data.to_vec(),
        });
    }
    let filtered = filter_modules(
        candidates,
        filter.phase.as_deref(),
        filter.match_query.as_deref(),
    );
    (scan, filtered)
}

pub fn extract_firmware_to_dir(
    data: &[u8],
    out_dir: &Path,
    path_hint: Option<&str>,
    filter: &UefiFilter,
) -> Result<ExtractReport, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create output directory {}: {e}", out_dir.display()))?;

    let (scan, filtered_mods) = collect_modules_or_standalone(data, path_hint, filter);
    let mut artifacts = Vec::new();

    for (idx, payload) in scan.payloads.iter().enumerate() {
        if let Some(ref q) = filter.match_query {
            if !payload
                .logical_path
                .to_ascii_lowercase()
                .contains(&q.to_ascii_lowercase())
            {
                continue;
            }
        }
        if payload.logical_path.ends_with("/decoded") || payload.logical_path.contains("embedded") {
            let rel = format!("payloads/payload_{idx:03}.bin");
            let full = out_dir.join(&rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
            }
            fs::write(&full, &payload.bytes).map_err(|e| format!("write failed: {e}"))?;
            artifacts.push(ExtractedArtifact {
                kind: "decoded-payload",
                relative_path: rel,
                size: payload.bytes.len(),
                sha256: sha256_hex(&payload.bytes),
                logical_path: payload.logical_path.clone(),
            });
        }
    }

    let mut used_paths = HashSet::new();
    let max_mods = if filter.limit == 0 {
        usize::MAX
    } else {
        filter.limit
    };
    let mut written_mods = 0usize;
    for m in filtered_mods.iter().take(max_mods) {
        let base_name = sanitize_component(&m.name);
        let mut rel = format!("modules/{}/{base_name}.efi", m.phase);
        if !used_paths.insert(rel.clone()) {
            rel = format!(
                "modules/{}/{base_name}_{}.efi",
                m.phase,
                &m.guid.chars().take(8).collect::<String>()
            );
            used_paths.insert(rel.clone());
        }
        let full = out_dir.join(&rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        fs::write(&full, &m.bytes).map_err(|e| format!("write failed: {e}"))?;
        written_mods += 1;
        artifacts.push(ExtractedArtifact {
            kind: "efi-module",
            relative_path: rel,
            size: m.bytes.len(),
            sha256: sha256_hex(&m.bytes),
            logical_path: m.logical_path.clone(),
        });
    }

    let report = ExtractReport {
        image_sha256: scan.image_sha256.clone(),
        output_directory: out_dir.display().to_string(),
        total_volumes: scan.volumes.len(),
        total_modules: filtered_mods.len(),
        artifacts_written: artifacts.len(),
        artifacts,
        limitations: scan.limitations.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&report)
        .map_err(|e| format!("serialize manifest failed: {e}"))?;
    fs::write(out_dir.join("extract_manifest.json"), manifest_bytes)
        .map_err(|e| format!("write extract_manifest.json failed: {e}"))?;

    let _ = written_mods;
    Ok(report)
}

pub fn decompile_firmware_to_dir(
    data: &[u8],
    out_dir: &Path,
    path_hint: Option<&str>,
    filter: &UefiFilter,
) -> Result<DecompileReport, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("cannot create output directory {}: {e}", out_dir.display()))?;

    let (scan, filtered_mods) = collect_modules_or_standalone(data, path_hint, filter);
    let max_mods = if filter.limit == 0 {
        500
    } else {
        filter.limit
    };
    let selected: Vec<&DecodedImageModule> = filtered_mods.iter().take(max_mods).collect();

    let mut limitations = scan.limitations.clone();
    if filtered_mods.len() > selected.len() {
        limitations.push(format!(
            "Module count truncated by --limit {} ({} matching modules available)",
            selected.len(),
            filtered_mods.len()
        ));
    }

    let mut used_dirs = HashSet::new();
    let mut records = Vec::with_capacity(selected.len());
    let mut phase_counts: HashMap<String, usize> = HashMap::new();

    for m in &selected {
        let base_name = sanitize_component(&m.name);
        let mut dir_name = base_name.clone();
        let phase_dir = out_dir.join(m.phase);
        if !used_dirs.insert((m.phase.to_string(), dir_name.clone())) {
            dir_name = format!(
                "{base_name}_{}",
                m.guid.chars().take(8).collect::<String>()
            );
            used_dirs.insert((m.phase.to_string(), dir_name.clone()));
        }
        let mod_dir = phase_dir.join(&dir_name);
        fs::create_dir_all(&mod_dir)
            .map_err(|e| format!("mkdir {} failed: {e}", mod_dir.display()))?;

        let efi_rel = format!("{}/{dir_name}/{base_name}.efi", m.phase);
        let h_rel = format!("{}/{dir_name}/{base_name}.h", m.phase);
        let c_rel = format!("{}/{dir_name}/{base_name}.c", m.phase);
        let asm_rel = format!("{}/{dir_name}/{base_name}.asm", m.phase);

        fs::write(out_dir.join(&efi_rel), &m.bytes)
            .map_err(|e| format!("write efi failed: {e}"))?;

        let artifact = analyze_efi_module_bytes(m, filter.include_decompile);
        fs::write(out_dir.join(&h_rel), artifact.header_text.as_bytes())
            .map_err(|e| format!("write .h failed: {e}"))?;
        fs::write(out_dir.join(&c_rel), artifact.c_text.as_bytes())
            .map_err(|e| format!("write .c failed: {e}"))?;
        fs::write(out_dir.join(&asm_rel), artifact.asm_text.as_bytes())
            .map_err(|e| format!("write .asm failed: {e}"))?;

        *phase_counts.entry(m.phase.to_string()).or_insert(0) += 1;
        records.push(DecompiledModuleRecord {
            guid: m.guid.clone(),
            name: m.name.clone(),
            phase: m.phase.to_string(),
            ffs_type: m.ffs_type.to_string(),
            container: artifact.container.to_string(),
            arch: artifact.arch_name,
            functions_discovered: artifact.functions_discovered,
            functions_decompiled: artifact.functions_decompiled,
            instructions_decoded: artifact.instructions_decoded,
            c_file: c_rel,
            h_file: h_rel,
            asm_file: asm_rel,
            efi_file: efi_rel,
            logical_path: m.logical_path.clone(),
        });
    }

    let manifest_rel = "firmware_manifest.json".to_string();
    let index_rel = "README.md".to_string();
    let report = DecompileReport {
        image_sha256: scan.image_sha256.clone(),
        output_directory: out_dir.display().to_string(),
        modules_found: filtered_mods.len(),
        modules_processed: records.len(),
        phase_counts,
        modules: records,
        manifest_file: manifest_rel.clone(),
        index_file: index_rel.clone(),
        limitations,
    };

    let manifest_json = serde_json::to_vec_pretty(&report)
        .map_err(|e| format!("serialize manifest failed: {e}"))?;
    fs::write(out_dir.join(&manifest_rel), manifest_json)
        .map_err(|e| format!("write manifest failed: {e}"))?;

    let readme = render_readme_index(&report);
    fs::write(out_dir.join(&index_rel), readme.as_bytes())
        .map_err(|e| format!("write README.md failed: {e}"))?;

    Ok(report)
}

struct ModuleArtifact {
    container: &'static str,
    arch_name: String,
    functions_discovered: usize,
    functions_decompiled: usize,
    instructions_decoded: usize,
    header_text: String,
    c_text: String,
    asm_text: String,
}

fn arch_from_te_machine(machine: u16) -> Option<rsleigh_api::Architecture> {
    match machine {
        0x8664 => Some(rsleigh_api::Architecture::X86_64),
        0x014c => Some(rsleigh_api::Architecture::X86_32),
        0xaa64 => Some(rsleigh_api::Architecture::AArch64),
        0x01c4 | 0x01c0 | 0x01c2 => Some(rsleigh_api::Architecture::ARM32),
        0x5064 => Some(rsleigh_api::Architecture::RiscV64),
        _ => None,
    }
}

fn analyze_efi_module_bytes(m: &DecodedImageModule, include_decompile: bool) -> ModuleArtifact {
    let ident = sanitize_component(&m.name).replace(['.', '-'], "_");
    let mut header_text = String::new();
    let _ = writeln!(header_text, "/**");
    let _ = writeln!(header_text, " * UEFI Reconstructed Header: {}", m.name);
    let _ = writeln!(header_text, " * GUID: {}", m.guid);
    let _ = writeln!(header_text, " * Phase: {} | FFS: {}", m.phase, m.ffs_type);
    let _ = writeln!(header_text, " * SHA256: {}", sha256_hex(&m.bytes));
    let _ = writeln!(header_text, " */");
    let _ = writeln!(header_text, "#pragma once");
    let _ = writeln!(header_text, "#include <stdint.h>");
    let _ = writeln!(header_text, "typedef uint64_t EFI_STATUS;");
    let _ = writeln!(header_text, "typedef void *EFI_HANDLE;");
    let _ = writeln!(header_text, "typedef void EFI_SYSTEM_TABLE;");
    let _ = writeln!(
        header_text,
        "EFI_STATUS {ident}_EntryPoint(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);"
    );

    // Resolve (container, arch, entry, segs, initial_syms) from either PE or TE ("VZ").
    let parsed: Option<(
        &'static str,
        rsleigh_api::Architecture,
        u64,
        Vec<(u64, u64, u64)>,
        Vec<(u64, String)>,
    )> = if let Some(te) = parse_te_image(&m.bytes) {
        arch_from_te_machine(te.machine).map(|arch| {
            let entry = te.image_base.wrapping_add(te.entry_rva as u64);
            let segs: Vec<(u64, u64, u64)> = te
                .sections
                .iter()
                .filter(|s| s.raw_size > 0 && (s.characteristics & 0x2000_0000 != 0 || s.name.contains("text")))
                .map(|s| {
                    (
                        te.image_base.wrapping_add(s.virtual_address as u64),
                        s.virtual_size.max(s.raw_size) as u64,
                        s.raw_offset as u64,
                    )
                })
                .collect();
            let syms = vec![(entry, format!("{ident}_EntryPoint"))];
            ("TE", arch, entry, segs, syms)
        })
    } else if let Ok(obj) = crate::cli::parse_object_lenient(&m.bytes) {
        crate::cli::parse_binary(&obj, &m.bytes).map(|(arch, segs, mut syms)| {
            let entry = match &obj {
                goblin::Object::PE(pe) => pe
                    .header
                    .optional_header
                    .map(|opt| pe.image_base as u64 + opt.standard_fields.address_of_entry_point as u64)
                    .unwrap_or_else(|| segs.first().map(|s| s.0).unwrap_or(0)),
                _ => segs.first().map(|s| s.0).unwrap_or(0),
            };
            if entry != 0 && !syms.iter().any(|(a, _)| *a == entry) {
                syms.push((entry, format!("{ident}_EntryPoint")));
            }
            ("PE", arch, entry, segs, syms)
        })
    } else {
        None
    };

    let Some((container, arch, entry, segs, mut syms)) = parsed else {
        return ModuleArtifact {
            container: "UNKNOWN",
            arch_name: "unknown".to_string(),
            functions_discovered: 0,
            functions_decompiled: 0,
            instructions_decoded: 0,
            header_text,
            c_text: format!("// Could not parse PE/TE image for {}\n", m.name),
            asm_text: format!("; Could not parse PE/TE image for {}\n", m.name),
        };
    };

    let existing: HashSet<u64> = syms.iter().map(|(a, _)| *a).collect();
    if entry != 0 && !segs.is_empty() {
        for (addr, fname) in crate::cli::discover_pe_functions(entry, &segs, &m.bytes, arch) {
            if !existing.contains(&addr) {
                syms.push((addr, fname));
            }
        }
    }
    syms.sort_by_key(|(a, _)| *a);
    syms.dedup_by_key(|(a, _)| *a);

    let arch_name = format!("{arch:?}");
    let mut decoder = rsleigh_api::Decoder::new(arch);
    let mut asm_text = String::new();
    let _ = writeln!(
        asm_text,
        "; {} ({}, {}, {} discovered functions)",
        m.name,
        container,
        arch_name,
        syms.len()
    );

    let mut c_text = String::new();
    let _ = writeln!(c_text, "// Decompiled by rsleigh (native UEFI pipeline)");
    let _ = writeln!(c_text, "// Module: {} | GUID: {} | Phase: {}", m.name, m.guid, m.phase);
    let _ = writeln!(c_text, "#include \"{ident}.h\"\n");

    let mut instructions_decoded = 0usize;
    let mut functions_decompiled = 0usize;
    let fn_cap = 200usize;

    for (addr, fname) in syms.iter().take(fn_cap) {
        let mut diag = Vec::new();
        let insts = crate::cli::decode_func_raw_with_diagnostics(
            *addr,
            &syms,
            &segs,
            &m.bytes,
            &mut decoder,
            &mut diag,
        );
        if insts.is_empty() {
            continue;
        }
        instructions_decoded += insts.len();
        let _ = writeln!(asm_text, "\n; === {fname} @ 0x{addr:x} ===");
        for (ia, inst) in &insts {
            let _ = writeln!(asm_text, "  0x{ia:08x}:  {}", inst.disassembly);
        }

        if include_decompile {
            let pseudocode = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rsleigh_decompile::decompile_with_diagnostics(
                    arch,
                    &insts,
                    Some(&m.bytes),
                    Some(Path::new(&m.name)),
                )
                .0
            }));
            match pseudocode {
                Ok(text) if !text.trim().is_empty() => {
                    functions_decompiled += 1;
                    let _ = writeln!(c_text, "// {fname} @ 0x{addr:x}");
                    let _ = writeln!(c_text, "{text}\n");
                }
                Ok(_) => {
                    let _ = writeln!(c_text, "// {fname} @ 0x{addr:x}: empty decompiler output");
                }
                Err(_) => {
                    let _ = writeln!(c_text, "// {fname} @ 0x{addr:x}: decompiler panicked");
                }
            }
        }
    }

    // Fallback: if TE or PE machine wasn't detected cleanly, label it cleanly.
    let _ = machine_name;

    ModuleArtifact {
        container,
        arch_name,
        functions_discovered: syms.len(),
        functions_decompiled,
        instructions_decoded,
        header_text,
        c_text,
        asm_text,
    }
}

fn render_readme_index(report: &DecompileReport) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# UEFI Firmware Decompilation Index\n");
    let _ = writeln!(md, "- Image SHA256: `{}`", report.image_sha256);
    let _ = writeln!(md, "- Modules discovered: {}", report.modules_found);
    let _ = writeln!(md, "- Modules processed: {}\n", report.modules_processed);
    let _ = writeln!(md, "## Phases\n");
    let mut phases: Vec<_> = report.phase_counts.iter().collect();
    phases.sort_by(|a, b| a.0.cmp(b.0));
    for (p, c) in phases {
        let _ = writeln!(md, "- **{p}**: {c}");
    }
    let _ = writeln!(md, "\n## Modules\n");
    let _ = writeln!(md, "| Phase | Name | Container | Arch | Functions | C Output |");
    let _ = writeln!(md, "|---|---|---|---|---|---|");
    for m in &report.modules {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {}/{} | `{}` |",
            m.phase, m.name, m.container, m.arch, m.functions_decompiled, m.functions_discovered, m.c_file
        );
    }
    md
}

pub fn write_text_artifact_summary<P: AsRef<Path>>(path: P) -> PathBuf {
    path.as_ref().to_path_buf()
}
