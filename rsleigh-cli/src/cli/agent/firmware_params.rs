//! Agent CLI handler for generic firmware parameter extraction.

use super::*;
use crate::firmware_params;
use serde_json::json;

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

pub(super) fn run(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let report = firmware_params::scan_firmware_params(data);
    let any = !report.vbt.is_empty()
        || !report.hda_pin_configs.is_empty()
        || !report.hda_subsystems.is_empty()
        || !report.hda_resets.is_empty()
        || !report.smbios_entry_points.is_empty()
        || !report.smbios_strings.is_empty()
        || !report.fsp.is_empty();
    let status = if any { "ok" } else { "partial" };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.firmware-params/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "platform": report.platform,
            "sources_scanned": report.sources_scanned,
            "raw_bytes_scanned": report.raw_bytes_scanned,
            "vbt": report.vbt,
            "hda_pin_configs": report.hda_pin_configs,
            "hda_subsystems": report.hda_subsystems,
            "hda_resets": report.hda_resets,
            "hda_codec_ids": report.hda_codec_ids,
            "smbios_entry_points": report.smbios_entry_points,
            "smbios_strings": report.smbios_strings,
            "fsp": report.fsp,
            "limitations": report.limitations,
        }));
    } else {
        println!(
            "Firmware params ({status}): {} source(s), {} byte(s) scanned",
            report.sources_scanned, report.raw_bytes_scanned
        );
        println!(
            "  VBT={} HDA(pin={} subsys={} reset={} codec_ids={}) SMBIOS(entry={} strings={}) FSP={}",
            report.vbt.len(),
            report.hda_pin_configs.len(),
            report.hda_subsystems.len(),
            report.hda_resets.len(),
            report.hda_codec_ids.len(),
            report.smbios_entry_points.len(),
            report.smbios_strings.len(),
            report.fsp.len()
        );
        for v in &report.vbt {
            println!(
                "  VBT {} @0x{:x} sig={:?} v{} vbt_size={} bdb v{} size={} blocks={}",
                v.source, v.offset, v.signature, v.version, v.vbt_size, v.bdb_version, v.bdb_size, v.block_count
            );
        }
        for f in &report.fsp {
            println!(
                "  FSP {} @0x{:x} image_id={} spec={} rev={} image_size=0x{:x} attr={}",
                f.source, f.offset, f.image_id, f.spec_version, f.image_revision, f.image_size, f.image_attribute_name
            );
        }
        for e in &report.smbios_entry_points {
            println!(
                "  SMBIOS {} @0x{:x} {} v{}.{} len={} checksum_valid={} dmi_anchor={}",
                e.source, e.offset, e.anchor, e.major, e.minor, e.length, e.checksum_valid, e.has_dmi_anchor
            );
        }
        for l in &report.limitations {
            println!("  limitation: {l}");
        }
    }
    Ok(status_exit(status))
}
