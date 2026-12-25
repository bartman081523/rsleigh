//! Agent CLI handlers for coreboot FMAP/CBFS image inspection.

use super::*;
use crate::coreboot;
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

pub(super) fn inspect(binary_path: &str, data: &[u8], args: &[String]) -> Result<u8, AgentError> {
    let json_mode = has_flag(args, "--json");
    let report = coreboot::inspect_coreboot(data);
    let has_any = coreboot::report_has_any(&report);
    let status = if has_any && report.limitations.is_empty() {
        "ok"
    } else {
        "partial"
    };

    if json_mode {
        emit(&json!({
            "schema": "rsleigh.coreboot-inspect/v1",
            "status": status,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "file": file_meta(binary_path, data),
            "fmap": report.fmap,
            "cbfs": report.cbfs,
            "limitations": report.limitations,
        }));
    } else {
        println!("coreboot inspect ({status})");
        if let Some(fmap) = &report.fmap {
            println!(
                "  FMAP @ 0x{:x}: {} v{}.{} base=0x{:x} size=0x{:x} areas={}",
                fmap.offset,
                fmap.name,
                fmap.version_major,
                fmap.version_minor,
                fmap.base,
                fmap.size,
                fmap.area_count
            );
            for a in &fmap.areas {
                println!(
                    "    [{}] {} off=0x{:x} size=0x{:x} flags=0x{:x} ({})",
                    a.index,
                    a.name,
                    a.offset,
                    a.size,
                    a.flags,
                    a.flag_names.join(",")
                );
            }
        }
        if let Some(cbfs) = &report.cbfs {
            if let Some(h) = &cbfs.header {
                println!(
                    "  CBFS header @ 0x{:x} ({:?}): version=0x{:x} romsize=0x{:x} bootblock=0x{:x} align={} arch=0x{:x}",
                    h.offset, cbfs.header_source, h.version, h.romsize, h.bootblocksize, h.align, h.architecture
                );
            }
            for f in &cbfs.files {
                println!(
                    "    [{}] {} type={} ({}) off=0x{:x} data=0x{:x}+0x{:x} attrs={}",
                    f.index,
                    f.name,
                    f.type_name,
                    f.file_type,
                    f.offset,
                    f.data_offset,
                    f.len,
                    f.attributes.len()
                );
                for a in &f.attributes {
                    println!(
                        "      attr {} len={} compression={:?} decompressed={:?}",
                        a.tag, a.len, a.compression, a.decompressed_size
                    );
                }
            }
        }
        for l in &report.limitations {
            println!("  limitation: {l}");
        }
    }

    Ok(status_exit(status))
}
