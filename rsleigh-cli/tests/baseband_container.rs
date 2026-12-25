//! Integration tests for generic firmware container inspection and
//! segmented raw-image loading (`--container-inspect`, `--layout`,
//! `--segment`).

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsleigh");

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rsleigh-baseband-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn pack_entry(tag: &str, offset: u32, load: u32, size: u32, checksum: u32, flags: u32) -> Vec<u8> {
    let mut raw_tag = tag.as_bytes().to_vec();
    assert!(raw_tag.len() <= 12);
    raw_tag.resize(12, 0);
    let mut out = raw_tag;
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&load.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out
}

fn build_toc_image() -> Vec<u8> {
    let mut image = vec![0u8; 272];
    let header_size = 192u32;
    image[0..32].copy_from_slice(&pack_entry("TOC", 0, 0, header_size, 0, 1));
    image[32..64].copy_from_slice(&pack_entry("BOOT", 192, 0x4000_0000, 32, 0, 0));
    image[64..96].copy_from_slice(&pack_entry("MAIN", 224, 0x4001_0000, 32, 0, 2));
    image[96..128].copy_from_slice(&pack_entry("OFFSET", 256, 0, 16, 0, 4));
    // Terminator at index 4 (offset 128..160), rest of header zero padding.
    // Payloads: ARM push {r4, lr} + BX lr in BOOT and MAIN.
    let arm_stub = [0x00u8, 0x40, 0x2d, 0xe9, 0x1e, 0xff, 0x2f, 0xe1];
    image[192..200].copy_from_slice(&arm_stub);
    image[224..232].copy_from_slice(&arm_stub);
    image[256..272].copy_from_slice(b"GENERIC_OFFSET_1");
    image
}

#[test]
fn container_inspect_reports_generic_toc_entries() {
    let dir = temp_dir("inspect");
    let image_path = dir.join("modem.bin");
    std::fs::write(&image_path, build_toc_image()).unwrap();

    let out = Command::new(BIN)
        .arg(&image_path)
        .arg("--container-inspect")
        .arg("--json")
        .output()
        .expect("run rsleigh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid container inspect JSON");
    assert_eq!(value["schema"], "rsleigh.container-inspect/v1");
    assert_eq!(value["format"], "generic_toc");
    assert_eq!(value["vendor"], "samsung");
    assert_eq!(value["header_size"], 192);
    let entries = value["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    let tags: Vec<&str> = entries
        .iter()
        .map(|e| e["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, ["TOC", "BOOT", "MAIN", "OFFSET"]);
    let segments = value["segments"].as_array().unwrap();
    assert_eq!(segments.len(), 3);
    assert_eq!(segments[0]["name"], "BOOT");
    assert_eq!(segments[0]["load_addr"], 0x4000_0000u64);
    assert_eq!(segments[0]["file_offset"], 192);
    assert_eq!(segments[0]["kind"], "code");
    assert_eq!(segments[2]["kind"], "metadata");
    let points = value["entry_points"].as_array().unwrap();
    assert_eq!(points.len(), 2);
    assert_eq!(points[0]["addr"], 0x4000_0000u64);
    assert_eq!(points[1]["addr"], 0x4001_0000u64);
}

#[test]
fn container_inspect_handles_raw_and_short_inputs() {
    let dir = temp_dir("inspect-raw");
    let raw_path = dir.join("blob.bin");
    std::fs::write(&raw_path, b"not a container at all, just bytes").unwrap();

    let out = Command::new(BIN)
        .arg(&raw_path)
        .arg("--container-inspect")
        .arg("--json")
        .output()
        .expect("run rsleigh");
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["format"], "raw");
    assert!(value["entries"].as_array().unwrap().is_empty());
    assert!(!value["warnings"].as_array().unwrap().is_empty());

    // Text rendering is also safe.
    let text_out = Command::new(BIN)
        .arg(&raw_path)
        .arg("--container-inspect")
        .output()
        .expect("run rsleigh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("Container:"));
    assert!(text.contains("format: raw"));
}

fn segmented_arm_layout() -> (Vec<u8>, Vec<u8>) {
    // Segment 1 at 0x40000000: ARM prologue, BX lr, plus ASCII marker.
    let mut main = Vec::new();
    main.extend_from_slice(&[0x00, 0x40, 0x2d, 0xe9]); // push {r4, lr}
    main.extend_from_slice(&[0x1e, 0xff, 0x2f, 0xe1]); // bx lr
    main.extend_from_slice(b"MAIN_SEGMENT_MARKER\0");
    // Segment 2 at 0x40010000: ARM prologue, BX lr, plus ASCII marker.
    let mut aux = Vec::new();
    aux.extend_from_slice(&[0x00, 0x40, 0x2d, 0xe9]); // push {r4, lr}
    aux.extend_from_slice(&[0x1e, 0xff, 0x2f, 0xe1]); // bx lr
    aux.extend_from_slice(b"AUX_SEGMENT_MARKER\0");
    (main, aux)
}

#[test]
fn layout_file_loads_multiple_segments_with_load_addresses() {
    let dir = temp_dir("layout");
    let (main, aux) = segmented_arm_layout();
    let main_path = dir.join("01_MAIN.bin");
    let aux_path = dir.join("02_AUX.bin");
    std::fs::write(&main_path, &main).unwrap();
    std::fs::write(&aux_path, &aux).unwrap();
    let layout = serde_json::json!({
        "schema": "raw-segments/v1",
        "arch": "arm32",
        "segments": [
            {"name": "MAIN", "file": "01_MAIN.bin", "load_addr": 0x40000000u64, "size": main.len(), "kind": "code"},
            {"name": "AUX", "file": "02_AUX.bin", "load_addr": 0x40010000u64, "size": aux.len(), "kind": "code"}
        ]
    });
    let layout_path = dir.join("layout.json");
    std::fs::write(&layout_path, serde_json::to_string(&layout).unwrap()).unwrap();

    // Function listing discovers both segment bases.
    let list_out = Command::new(BIN)
        .arg(&main_path)
        .arg("--layout")
        .arg(&layout_path)
        .output()
        .expect("run rsleigh");
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        list_stdout.contains("0x40000000"),
        "missing MAIN base:\n{list_stdout}"
    );
    assert!(
        list_stdout.contains("0x40010000"),
        "missing AUX base:\n{list_stdout}"
    );

    // String search reports the AUX marker at its virtual address.
    let search_out = Command::new(BIN)
        .arg(&main_path)
        .arg("--layout")
        .arg(&layout_path)
        .arg("--raw")
        .arg("arm32")
        .arg("--search")
        .arg("AUX_SEGMENT_MARKER")
        .arg("--json")
        .output()
        .expect("run rsleigh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        search_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&search_out.stdout).expect("valid search JSON");
    let hits = value["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["string_at"], "0x40010008");
}

#[test]
fn segment_specs_split_main_image_and_raw_vulnscan_supports_segments() {
    let dir = temp_dir("segment");
    let (main, aux) = segmented_arm_layout();
    let mut image = Vec::new();
    image.extend_from_slice(&main);
    let aux_offset = image.len();
    image.extend_from_slice(&aux);
    let image_path = dir.join("combined.bin");
    std::fs::write(&image_path, &image).unwrap();

    let main_spec = format!("0:{}:0x40000000:MAIN", main.len());
    let aux_spec = format!("{}:{}:0x40010000:AUX", aux_offset, aux.len());

    let search_out = Command::new(BIN)
        .arg(&image_path)
        .arg("--raw")
        .arg("arm32")
        .arg("--segment")
        .arg(&main_spec)
        .arg("--segment")
        .arg(&aux_spec)
        .arg("--search")
        .arg("MAIN_SEGMENT_MARKER")
        .arg("--json")
        .output()
        .expect("run rsleigh");
    assert!(search_out.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&search_out.stdout).expect("valid search JSON");
    let hits = value["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["string_at"], "0x40000008");

    // Raw vulnscan now supports raw segments instead of printing Unsupported.
    let vuln_out = Command::new(BIN)
        .arg(&image_path)
        .arg("--raw")
        .arg("arm32")
        .arg("--segment")
        .arg(&main_spec)
        .arg("--segment")
        .arg(&aux_spec)
        .arg("--vulnscan")
        .output()
        .expect("run rsleigh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        vuln_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&vuln_out.stderr)
    );
    let vuln_stdout = String::from_utf8_lossy(&vuln_out.stdout);
    assert!(vuln_stdout.contains("=== Vulnerability Scan:"), "{vuln_stdout}");
    assert!(vuln_stdout.contains("Summary:"), "{vuln_stdout}");
    assert!(!vuln_stdout.contains("Unsupported"), "{vuln_stdout}");
}

#[test]
fn invalid_layout_and_segment_specs_exit_nonzero() {
    let dir = temp_dir("invalid");
    let image_path = dir.join("image.bin");
    std::fs::write(&image_path, vec![0u8; 64]).unwrap();

    let bad_segment = Command::new(BIN)
        .arg(&image_path)
        .arg("--raw")
        .arg("arm32")
        .arg("--segment")
        .arg("0:999999:0x40000000:BIG")
        .output()
        .expect("run rsleigh");
    assert!(!bad_segment.status.success());

    let missing_layout = Command::new(BIN)
        .arg(&image_path)
        .arg("--layout")
        .arg(dir.join("missing.json"))
        .output()
        .expect("run rsleigh");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!missing_layout.status.success());
}
