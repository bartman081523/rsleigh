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

// ============================================================================
// GPIO table / ACPI MMIO scanner (`--uefi-gpio`)
// ============================================================================

fn alderlake_status(report: &uefi::gpio::AlderLakeGpioReport) -> &'static str {
    if report.tables.is_empty() || report.merged_pads.is_empty() {
        "partial"
    } else {
        "ok"
    }
}

fn amd_status(report: &uefi::gpio::AmdGpioReport) -> &'static str {
    // Only count concrete AMD GPIO/IOMUX/APCB evidence as `ok`. Raw MMIO
    // accesses to undocumented offsets (e.g. Intel eSPI at 0xFED85xxx) or a
    // heuristic 3-byte AGESA scan on an Intel/Award ROM are reported as
    // `partial`. Legacy non-UEFI Award images can contain random byte runs
    // that pass the 3-byte AGESA heuristic despite having zero executable
    // modules; never report `ok` when no UEFI module was decoded.
    if report.modules_scanned == 0 && report.apcb_blocks.is_empty() {
        // Non-UEFI legacy images (e.g. Award BIOS) can contain random byte runs
        // that pass the 3-byte heuristic; without UEFI modules or real APCB
        // containers, heuristic-only tables must not be reported as `ok`.
        return "partial";
    }
    let has_evidence = !report.gpio_pins.is_empty()
        || !report.iomux_pins.is_empty()
        || !report.banked_gpio_pins.is_empty()
        || !report.remote_gpio_pins.is_empty()
        || report
            .agesa_tables
            .iter()
            .any(|t| t.kind == "acpi_reg_write" || t.kind == "gpio_control_3byte")
        || !report.apcb_blocks.is_empty();
    if has_evidence {
        "ok"
    } else {
        "partial"
    }
}

pub(super) fn gpio(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let platform = value_arg(args, "--platform")?.unwrap_or("auto");
    let fsp_profiles = uefi::fsp_gpio::fsp_profile_names();
    let is_valid = matches!(platform, "auto" | "alderlake" | "amd-sb800" | "intel-pch")
        || uefi::fsp_gpio::is_fsp_profile(platform);
    if !is_valid {
        return Err(AgentError::new(
            "invalid_value",
            format!(
                "--platform must be auto, alderlake, amd-sb800, intel-pch, or an Intel FSP profile ({}) (got {platform})",
                fsp_profiles.join(", ")
            ),
        ));
    }

    let scan = uefi::scan_firmware(data);

    // AMD boards (Cezanne/Matisse/SB800-derived FCH) carry APCB token blocks
    // and Amd*/Fch* modules. Detect those cheaply before running the Intel
    // Alder Lake / FSP scanners, which otherwise walk every payload per
    // profile on AMD ROMs. Match module-name prefixes / word boundaries rather
    // than substring `amd` (which otherwise matches Intel `NvramDxe`).
    let looks_like_amd = !uefi::gpio::scan_apcb_blocks(data).is_empty()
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

    let alderlake_report = if matches!(platform, "alderlake")
        || (platform == "auto" && !looks_like_amd)
    {
        Some(uefi::gpio::scan_alderlake_with_firmware(
            data,
            &scan,
            Some(binary_path),
        ))
    } else {
        None
    };
    let fsp_report = if platform == "auto" {
        if looks_like_amd {
            None
        } else {
            Some(uefi::fsp_gpio::scan_fsp_gpio_with_profile_and_firmware(
                data,
                &scan,
                Some(binary_path),
                None,
            ))
        }
    } else if uefi::fsp_gpio::is_fsp_profile(platform) {
        Some(uefi::fsp_gpio::scan_fsp_gpio_with_profile_and_firmware(
            data,
            &scan,
            Some(binary_path),
            Some(platform),
        ))
    } else {
        None
    };
    let mut intel_pch_report: Option<uefi::gpio::IntelPchGpioReport> = None;
    let selected = if platform == "auto" {
        if looks_like_amd {
            "amd-sb800"
        } else if alderlake_report.as_ref().is_some_and(|r| !r.tables.is_empty()) {
            "alderlake"
        } else if fsp_report.as_ref().is_some_and(|r| !r.tables.is_empty()) {
            fsp_report.as_ref().unwrap().platform
        } else {
            let report = uefi::gpio::scan_intel_pch_with_firmware(data, &scan);
            let has_pch_evidence = !report.pch_modules.is_empty()
                || !report.mmio_addresses.is_empty()
                || !report.pci_config_ports.is_empty()
                || !report.gpio_tables.is_empty();
            if has_pch_evidence {
                intel_pch_report = Some(report);
                "intel-pch"
            } else {
                "amd-sb800"
            }
        }
    } else {
        platform
    };

    match selected {
        "alderlake" => {
            let report = alderlake_report.expect("computed above");
            emit_alderlake(binary_path, data, json_mode, &report)
        }
        "amd-sb800" => {
            let report = uefi::gpio::scan_amd_sb800_with_firmware(data, &scan);
            emit_amd(binary_path, data, json_mode, &report)
        }
        "intel-pch" => {
            let report = intel_pch_report
                .unwrap_or_else(|| uefi::gpio::scan_intel_pch_with_firmware(data, &scan));
            emit_intel_pch(binary_path, data, json_mode, &report)
        }
        profile if uefi::fsp_gpio::is_fsp_profile(profile) => {
            let report = if let Some(report) = fsp_report {
                report
            } else {
                uefi::fsp_gpio::scan_fsp_gpio_with_profile_and_firmware(
                    data,
                    &scan,
                    Some(binary_path),
                    Some(profile),
                )
            };
            emit_fsp(binary_path, data, json_mode, &report)
        }
        _ => unreachable!(),
    }
}

fn fsp_status(report: &uefi::fsp_gpio::FspGpioReport) -> &'static str {
    if report.tables.is_empty() || report.merged_pads.is_empty() {
        "partial"
    } else {
        "ok"
    }
}

fn emit_fsp(
    binary_path: &str,
    data: &[u8],
    json_mode: bool,
    report: &uefi::fsp_gpio::FspGpioReport,
) -> Result<u8, AgentError> {
    let status = fsp_status(report);
    let limitations = report.limitations.clone();
    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-gpio/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "platform": report.platform,
            "payloads_scanned": report.payloads_scanned,
            "total_valid_entries": report.total_valid_entries,
            "rejected_candidates": report.rejected_candidates,
            "tables": report.tables,
            "merged_pads": report.merged_pads,
            "coreboot_header": report.coreboot_header,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI GPIO ({status}, {}): {} chain(s), {} main pad(s), {} valid entries, {} payload(s) scanned, {} rejected candidate(s)",
            report.platform,
            report.tables.len(),
            report.merged_pads.len(),
            report.total_valid_entries,
            report.payloads_scanned,
            report.rejected_candidates
        );
        for t in &report.tables {
            println!(
                "  chain[{}] role={} source={} offset=0x{:x} entries={} unique_pads={} pads={} duplicates={} file={}",
                t.table_index,
                t.role,
                t.source,
                t.offset,
                t.entry_count,
                t.unique_pads,
                t.pads.len(),
                t.duplicate_count,
                t.file
            );
        }
        for l in &limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}

fn emit_alderlake(
    binary_path: &str,
    data: &[u8],
    json_mode: bool,
    report: &uefi::gpio::AlderLakeGpioReport,
) -> Result<u8, AgentError> {
    let status = alderlake_status(report);
    let limitations = report.limitations.clone();
    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-gpio/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "platform": "alderlake",
            "modules_scanned": report.modules_scanned,
            "rejected_candidates": report.rejected_candidates,
            "tables": report.tables,
            "merged_pads": report.merged_pads,
            "coreboot_header": report.coreboot_header,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI GPIO ({status}, alderlake): {} table(s), {} merged pad(s), {} module(s), {} rejected candidate(s)",
            report.tables.len(),
            report.merged_pads.len(),
            report.modules_scanned,
            report.rejected_candidates
        );
        for t in &report.tables {
            println!(
                "  table[{}] offset={} entries={} vgpio={} confidence={:.2} pads={}",
                t.table_index,
                t.offset,
                t.entry_count,
                t.is_vgpio,
                t.confidence,
                t.pads.len()
            );
        }
        for l in &limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}



fn intel_pch_status(report: &uefi::gpio::IntelPchGpioReport) -> &'static str {
    // `ok` only when a literal vendor stock pin table was recovered from the
    // PE/TE data sections (SBPEI-style sparse override list or LP-mode full
    // 96-entry table). Literal/module evidence alone remains `partial`.
    if report.gpio_tables.is_empty() {
        "partial"
    } else {
        "ok"
    }
}

fn emit_intel_pch(
    binary_path: &str,
    data: &[u8],
    json_mode: bool,
    report: &uefi::gpio::IntelPchGpioReport,
) -> Result<u8, AgentError> {
    let status = intel_pch_status(report);
    let limitations = report.limitations.clone();
    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-gpio/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "platform": report.platform,
            "modules_scanned": report.modules_scanned,
            "decoded_instructions": report.decoded_instructions,
            "pch_modules": report.pch_modules,
            "gpio_tables": report.gpio_tables,
            "mmio_addresses": report.mmio_addresses,
            "mmio_bases": report.mmio_bases,
            "pci_config_ports": report.pci_config_ports,
            "candidate_register_offsets": report.candidate_register_offsets,
            "io_port_immediates": report.io_port_immediates,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI GPIO ({status}, intel-pch): {} module(s), {} stock pin table(s), {} PCH module name(s), {} MMIO address(es), {} PCI config port(s), {} candidate offset(s)",
            report.modules_scanned,
            report.gpio_tables.len(),
            report.pch_modules.len(),
            report.mmio_addresses.len(),
            report.pci_config_ports.len(),
            report.candidate_register_offsets.len()
        );
        for t in &report.gpio_tables {
            println!(
                "  gpio_table[{}] module={} section={} offset=0x{:x} entries={}",
                t.table_kind,
                t.module,
                t.section,
                t.section_offset,
                t.entry_count
            );
            if let Some(m) = &t.override_masks {
                println!(
                    "    override_masks: use_sel={:?} io_sel={:?} level={:?} invert={} blink={} reset={:?}",
                    m.use_sel, m.io_sel, m.level, m.invert, m.blink, m.reset_rsmrst
                );
            }
            for e in &t.entries {
                println!("    pin {} cfg {}", e.pin, e.config);
            }
        }
        for m in &report.pch_modules {
            println!("  pch_module: {m}");
        }
        for a in &report.mmio_addresses {
            println!("  mmio_address: {a}");
        }
        for p in &report.pci_config_ports {
            println!("  pci_config_port: {p}");
        }
        for l in &limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}

fn emit_amd(
    binary_path: &str,
    data: &[u8],
    json_mode: bool,
    report: &uefi::gpio::AmdGpioReport,
) -> Result<u8, AgentError> {
    let status = amd_status(report);
    let limitations = report.limitations.clone();
    if json_mode {
        emit(&json!({
            "schema": "rsleigh.uefi-gpio/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "platform": report.platform,
            "modules_scanned": report.modules_scanned,
            "decoded_instructions": report.decoded_instructions,
            "acpi_mmio_constants": report.acpi_mmio_constants,
            "gpio_pins": report.gpio_pins,
            "iomux_pins": report.iomux_pins,
            "banked_gpio_pins": report.banked_gpio_pins,
            "remote_gpio_pins": report.remote_gpio_pins,
            "smi_registers": report.smi_registers,
            "mmio_accesses": report.mmio_accesses,
            "helper_calls": report.helper_calls,
            "agesa_tables": report.agesa_tables,
            "apcb_blocks": report.apcb_blocks,
            "blocks": report.blocks,
            "limitations": limitations,
        }));
    } else {
        println!(
            "UEFI GPIO ({status}, amd-sb800): {} module(s), {} MMIO access(es), {} helper call(s), {} AGESA table(s)",
            report.modules_scanned,
            report.mmio_accesses.len(),
            report.helper_calls.len(),
            report.agesa_tables.len()
        );
        println!(
            "  gpio_pins={} iomux_pins={} banked_gpio_pins={} remote_gpio_pins={} smi_registers={} constants={}",
            report.gpio_pins.len(),
            report.iomux_pins.len(),
            report.banked_gpio_pins.len(),
            report.remote_gpio_pins.len(),
            report.smi_registers.len(),
            report.acpi_mmio_constants.len()
        );
        for p in &report.gpio_pins {
            println!(
                "  gpio pin {} offset {} accesses={} writes={} rmw={}",
                p.pin, p.offset, p.accesses, p.writes, p.helper_rmw
            );
        }
        for p in &report.banked_gpio_pins {
            println!(
                "  banked gpio pin {} offset {} accesses={} writes={} rmw={}",
                p.pin, p.offset, p.accesses, p.writes, p.helper_rmw
            );
        }
        for p in &report.remote_gpio_pins {
            println!(
                "  remote gpio pin {} offset {} accesses={} writes={} rmw={}",
                p.pin, p.offset, p.accesses, p.writes, p.helper_rmw
            );
        }
        for l in &limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}

/// Generic stock -> coreboot autoport reconstruction and audit (`--uefi-autoport`).
pub(super) fn autoport(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let platform = value_arg(args, "--platform")?.unwrap_or("auto");
    if !uefi::autoport::is_valid_platform(platform) {
        return Err(AgentError::new(
            "invalid_value",
            format!(
                "--platform must be one of {} (got {platform})",
                uefi::autoport::platform_choices().join(", ")
            ),
        ));
    }
    let coreboot_gpio = if let Some(path) = value_arg(args, "--coreboot-gpio")? {
        let text = std::fs::read_to_string(path).map_err(|e| {
            AgentError::new(
                "input_unreadable",
                format!("cannot read --coreboot-gpio {path}: {e}"),
            )
        })?;
        Some((path, text))
    } else {
        None
    };
    let board_paths = values_arg(args, "--coreboot-board")?;
    let coreboot_board = if board_paths.is_empty() {
        None
    } else {
        let mut files: Vec<(String, String)> = Vec::new();
        for path in board_paths {
            let p = Path::new(path);
            let meta = std::fs::metadata(p).map_err(|e| {
                AgentError::new(
                    "input_unreadable",
                    format!("cannot stat --coreboot-board {path}: {e}"),
                )
            })?;
            if meta.is_dir() {
                for name in [
                    "Kconfig",
                    "Kconfig.name",
                    "board_info.txt",
                    "devicetree.cb",
                    "hda_verb.c",
                    "data.vbt",
                ] {
                    let candidate = p.join(name);
                    if let Ok(bytes) = std::fs::read(&candidate) {
                        files.push((
                            name.to_string(),
                            String::from_utf8_lossy(&bytes).into_owned(),
                        ));
                    }
                }
            } else {
                let bytes = std::fs::read(p).map_err(|e| {
                    AgentError::new(
                        "input_unreadable",
                        format!("cannot read --coreboot-board {path}: {e}"),
                    )
                })?;
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string());
                files.push((name, String::from_utf8_lossy(&bytes).into_owned()));
            }
        }
        if files.is_empty() {
            Some(uefi::autoport::CorebootBoardMetadata {
                mainboard_dir: None,
                kconfig_part_number: None,
                kconfig_selected: Vec::new(),
                board_info: std::collections::BTreeMap::new(),
                devicetree_soc: Vec::new(),
                devicetree_devices_on: Vec::new(),
                devicetree_devices_off: Vec::new(),
                hda_verb_codec_ids: Vec::new(),
                hda_pin_configs: Vec::new(),
                hda_subsystems: Vec::new(),
                hda_resets: Vec::new(),
                data_vbt_signature: None,
                limitations: vec![
                    "No recognized coreboot board metadata files were found in the supplied --coreboot-board path(s).".to_string(),
                ],
            })
        } else {
            Some(uefi::autoport::parse_coreboot_board_metadata(&files))
        }
    };
    let report = uefi::autoport::build_autoport_report_with_board(
        data,
        platform,
        coreboot_gpio.as_ref().map(|(p, t)| (*p, t.as_str())),
        coreboot_board,
    );
    let status = report.status;
    if json_mode {
        emit(&json!({
            "schema": report.schema,
            "status": status,
            "tool_version": report.tool_version,
            "file": file_meta(binary_path, data),
            "platform": report.platform,
            "tables_scanned": report.tables_scanned,
            "reconstructed_pins": report.reconstructed_pins,
            "register_trace": report.register_trace,
            "simulator_warnings": report.simulator_warnings,
            "coreboot_audit": report.coreboot_audit,
            "coreboot_header": report.coreboot_header,
            "coreboot_board": report.coreboot_board,
            "firmware_params": report.firmware_params,
            "limitations": report.limitations,
        }));
    } else {
        println!(
            "UEFI autoport ({status}, {}): {} pin(s), {} table(s), {} register trace line(s), {} simulator warning(s)",
            report.platform,
            report.reconstructed_pins.len(),
            report.tables_scanned,
            report.register_trace.len(),
            report.simulator_warnings.len()
        );
        if let Some(board) = &report.coreboot_board {
            println!(
                "  coreboot board: dir={:?} part={:?} soc={:?} on={:?} off={:?}",
                board.mainboard_dir,
                board.kconfig_part_number,
                board.devicetree_soc,
                board.devicetree_devices_on,
                board.devicetree_devices_off
            );
        }
        if let Some(fw) = &report.firmware_params {
            println!(
                "  firmware params: vbt={} hda_pin_cfgs={} hda_subsystems={} hda_resets={} codecs={:?} smbios_eps={} fsp_records={}",
                fw.vbt_count,
                fw.hda_pin_config_count,
                fw.hda_subsystem_count,
                fw.hda_reset_count,
                fw.hda_codec_ids,
                fw.smbios_entry_point_count,
                fw.fsp_record_count
            );
        }
        for pin in report.reconstructed_pins.iter().take(40) {
            println!(
                "  {} mode={:?} dir={:?} level={:?} invert={:?} reset={:?} pull={:?} sense={:?} interrupt={:?} trigger={:?} src={} raw={}",
                pin.id, pin.mode, pin.direction, pin.level, pin.invert, pin.reset, pin.pull, pin.sense, pin.interrupt, pin.trigger, pin.source, pin.raw
            );
        }
        for (reg, val) in &report.register_trace {
            println!("  sim {reg} = {val}");
        }
        for w in &report.simulator_warnings {
            println!("  simulator_warning: {w}");
        }
        if let Some(audit) = &report.coreboot_audit {
            println!(
                "  coreboot audit: compared={} matches={} mismatches={} unresolved={}",
                audit.compared_pins,
                audit.proved_matches,
                audit.proved_mismatches,
                audit.unresolved_pins
            );
            for f in audit.findings.iter().take(60) {
                println!(
                    "    [{}] {} {}: vendor={} coreboot={} ({})",
                    f.confidence, f.pad, f.field, f.vendor_value, f.coreboot_value, f.detail
                );
            }
        }
        for l in &report.limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}
