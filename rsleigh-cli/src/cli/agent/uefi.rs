//! Agent CLI handlers for UEFI firmware inspection, NVRAM, HII IFR, extraction, and decompilation.

use super::*;
use crate::uefi;
use serde_json::json;
use std::path::Path;

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn file_meta(binary_path: &str, data: &[u8]) -> serde_json::Value {
    json!({
        "path": binary_path,
        "size": data.len(),
        "hashes": {
            "md5": compute_md5(data),
            "sha256": compute_sha256(data),
        }
    })
}

pub(super) fn inspect(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let scan = uefi::scan_firmware(data);
    let standalone_efi = uefi::is_efi_executable(data);
    let has_uefi = !scan.volumes.is_empty()
        || !scan.psp_directories.is_empty()
        || scan.phoenix.is_some()
        || standalone_efi;

    let mut limitations = scan.limitations.clone();
    if !has_uefi {
        limitations.push(
            "No UEFI firmware volume (_FVH), EFI PE/TE module, AMD PSP directory, or Phoenix BIOS container detected."
                .to_string(),
        );
    }

    let status = if has_uefi && limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-inspect/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "standalone_efi": standalone_efi,
            "volumes": scan.volumes,
            "psp_directories": scan.psp_directories,
            "modules": scan.modules,
            "phoenix": scan.phoenix,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI inspect ({status}): {} volume(s), {} executable module(s), {} PSP dir(s)",
            scan.volumes.len(),
            scan.modules.len(),
            scan.psp_directories.len()
        );
        for v in &scan.volumes {
            println!(
                "  {} offset=0x{:x} len=0x{:x} files={}",
                v.logical_path,
                v.offset,
                v.observed_length,
                v.files.len()
            );
        }
        for l in &limitations {
            println!("  limitation: {l}");
        }
    }

    Ok(status_exit(status))
}

pub(super) fn nvram(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let diff_path = value_arg(args, "--diff-with")?;
    let scan = uefi::scan_firmware(data);
    let payloads: Vec<(String, Vec<u8>)> = scan
        .payloads
        .iter()
        .map(|p| (p.logical_path.clone(), p.bytes.clone()))
        .collect();
    let report = uefi::nvram::scan_nvram_image(data, &payloads);

    let diff_report = if let Some(other) = diff_path {
        let other_bytes = std::fs::read(other).map_err(|e| {
            AgentError::new(
                "input_unreadable",
                format!("cannot read --diff-with file {other}: {e}"),
            )
        })?;
        let other_scan = uefi::scan_firmware(&other_bytes);
        let other_payloads: Vec<(String, Vec<u8>)> = other_scan
            .payloads
            .iter()
            .map(|p| (p.logical_path.clone(), p.bytes.clone()))
            .collect();
        let other_nv = uefi::nvram::scan_nvram_image(&other_bytes, &other_payloads);
        Some(uefi::nvram::diff_nvram_reports(&report, &other_nv))
    } else {
        None
    };

    let mut limitations = scan.limitations;
    if report.store_count == 0 {
        limitations.push("No AMI NVAR variable stores detected.".to_string());
    }
    let status = if report.store_count > 0 && limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-nvram/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "nvram": report,
            "diff": diff_report,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI NVRAM ({status}): {} store(s), {} valid entries",
            report.store_count, report.valid_entries
        );
        for store in &report.stores {
            println!("  {} @ 0x{:x} ({} entries)", store.source_path, store.offset, store.entry_count);
            for e in store.entries.iter().take(20) {
                println!("    {} (len={}, valid={})", e.name, e.data_len, e.valid);
            }
        }
        if let Some(d) = diff_report {
            println!(
                "Diff: +{} -{} ~{} ={}",
                d.added, d.removed, d.modified, d.unchanged
            );
        }
    }

    Ok(status_exit(status))
}

pub(super) fn hii(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let query = value_arg(args, "--match")?;
    let scan = uefi::scan_firmware(data);
    let payloads: Vec<(String, Vec<u8>)> = scan
        .payloads
        .iter()
        .map(|p| (p.logical_path.clone(), p.bytes.clone()))
        .collect();
    let report = uefi::hii::scan_hii_image(data, &payloads, query);

    let mut limitations = scan.limitations;
    if report.formset_count == 0 {
        limitations.push("No HII IFR form packages detected.".to_string());
    }
    let status = if report.formset_count > 0 && limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-hii/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "hii": report,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI HII ({status}): {} formset(s), {} question(s), {} string table(s)",
            report.formset_count, report.question_count, report.string_table_count
        );
        for fs in &report.formsets {
            for form in &fs.forms {
                for q in &form.questions {
                    println!(
                        "  [0x{:03x}] {} = {} (options={})",
                        q.var_offset,
                        q.varstore_name.as_deref().unwrap_or("?"),
                        q.prompt.as_deref().unwrap_or("<unnamed>"),
                        q.options.len()
                    );
                }
            }
        }
    }

    Ok(status_exit(status))
}

pub(super) fn extract(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let out_dir = value_arg(args, "--uefi-extract")?
        .ok_or_else(|| AgentError::new("missing_value", "--uefi-extract requires DIR"))?;
    let filter = uefi::decompile::UefiFilter {
        phase: value_arg(args, "--phase")?.map(str::to_string),
        match_query: value_arg(args, "--match")?.map(str::to_string),
        limit: number_arg(args, "--limit", 0)?,
        include_decompile: false,
    };

    let report = uefi::decompile::extract_firmware_to_dir(
        data,
        Path::new(out_dir),
        Some(binary_path),
        &filter,
    )
    .map_err(|e| AgentError::new("write_failed", e))?;

    let mut limitations = report.limitations.clone();
    if report.artifacts_written == 0 {
        limitations.push("No UEFI payloads or EFI modules extracted from input.".to_string());
    }
    let status = if report.artifacts_written > 0 && limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-extract/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "extract": report,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI extract ({status}): {} artifact(s) written to {}",
            report.artifacts_written, report.output_directory
        );
    }

    Ok(status_exit(status))
}

pub(super) fn decompile(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let out_dir = value_arg(args, "--uefi-decompile")?
        .ok_or_else(|| AgentError::new("missing_value", "--uefi-decompile requires DIR"))?;
    let filter = uefi::decompile::UefiFilter {
        phase: value_arg(args, "--phase")?.map(str::to_string),
        match_query: value_arg(args, "--match")?.map(str::to_string),
        limit: number_arg(args, "--limit", 100)?,
        include_decompile: !has_flag(args, "--no-decompile"),
    };

    let report = uefi::decompile::decompile_firmware_to_dir(
        data,
        Path::new(out_dir),
        Some(binary_path),
        &filter,
    )
    .map_err(|e| AgentError::new("write_failed", e))?;

    let mut limitations = report.limitations.clone();
    if report.modules_processed == 0 {
        limitations.push("No UEFI PE/TE executable modules found to decompile.".to_string());
    }
    let status = if report.modules_processed > 0 && limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-decompile/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "decompile": report,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI decompile ({status}): {} module(s) processed into {}",
            report.modules_processed, report.output_directory
        );
    }

    Ok(status_exit(status))
}
