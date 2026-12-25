//! Integration tests for our-branch raw analysis additions: structured raw
//! function listing/decompilation/disassembly, ARM32 xrefs, batch search
//! (`--search-file`), raw IOC path/NDJSON output, raw XOR strings, and raw
//! vulnscan NDJSON/text modes.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsleigh");
const BASE: u64 = 0x4000_0000;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rsleigh-raw-analysis-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn encode_thumb_mov16(prefix: u16, value: u16, rd: u8) -> [u8; 4] {
    let imm4 = (value >> 12) & 0xF;
    let i = (value >> 11) & 1;
    let imm3 = (value >> 8) & 0x7;
    let imm8 = value & 0xFF;
    let hw1 = prefix | (i << 10) | imm4;
    let hw2 = (imm3 << 12) | (((rd as u16) & 0xF) << 8) | imm8;
    let mut out = [0u8; 4];
    out[0..2].copy_from_slice(&hw1.to_le_bytes());
    out[2..4].copy_from_slice(&hw2.to_le_bytes());
    out
}

fn encode_movw_movt(value: u32, rd: u8) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&encode_thumb_mov16(0xF240, (value & 0xFFFF) as u16, rd));
    out[4..8].copy_from_slice(&encode_thumb_mov16(0xF2C0, (value >> 16) as u16, rd));
    out
}

fn push_cstr(buf: &mut Vec<u8>, value: &str) -> usize {
    let offset = buf.len();
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
    offset
}

struct SyntheticCode {
    bytes: Vec<u8>,
    check_offset: usize,
}

fn build_main_code() -> SyntheticCode {
    let mut code = vec![0u8; 0x400];

    // ARM function at BASE.
    code[0x00..0x04].copy_from_slice(&[0x10, 0x40, 0x2D, 0xE9]); // push {r4,lr}
    code[0x04..0x08].copy_from_slice(&[0x0D, 0x00, 0x00, 0xEB]); // bl BASE+0x40
    code[0x08..0x0C].copy_from_slice(&[0x1E, 0xFF, 0x2F, 0xE1]); // bx lr

    // Thumb function at BASE+0x40 (discovered via BL target and prologue).
    code[0x40..0x44].copy_from_slice(&[0x10, 0xB5, 0x70, 0x47]);

    // Strings starting at 0x100.
    let mut data = Vec::new();
    let string_base = 0x100usize;
    let http_off = push_cstr(&mut data, "http://update.example.com/shell");
    let check_off = push_cstr(&mut data, "check.example.org");
    let email_off = push_cstr(&mut data, "user@example.org");
    let path_off = push_cstr(&mut data, "/dev/block/by-name/modem");
    let ip_off = push_cstr(&mut data, "192.168.178.17");
    let radio_off = push_cstr(&mut data, "RADIO_SECRET_TOKEN");
    let dup_off = push_cstr(&mut data, "DUPLICATE_TOKEN");
    code[string_base..string_base + data.len()].copy_from_slice(&data);
    let _ = (http_off, email_off, path_off, ip_off, radio_off, dup_off);

    // MOVW/MOVT pair loading the address of "check.example.org".
    let check_va = BASE + (string_base + check_off) as u64;
    code[0x20..0x28].copy_from_slice(&encode_movw_movt(check_va as u32, 0));

    // Exact binary payload, LE constant, and XOR-obfuscated string.
    code[0x200..0x210]
        .copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                           0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    code[0x210..0x214].copy_from_slice(&[0xEF, 0xBE, 0xAD, 0xDE]);
    let xor_plain = b"http://xor.example.net/shell";
    for (i, b) in xor_plain.iter().enumerate() {
        code[0x240 + i] = b ^ 0xAA;
    }

    SyntheticCode {
        bytes: code,
        check_offset: string_base + check_off,
    }
}

fn write_layout(dir: &std::path::Path, main: &[u8]) -> std::path::PathBuf {
    let meta = b"METADATA_SECRET_STRING\0secret.example.com\0";
    let nv = b"NV_SECRET_STRING\0nv.example.net\0";
    std::fs::write(dir.join("main.bin"), main).unwrap();
    std::fs::write(dir.join("meta.bin"), meta).unwrap();
    std::fs::write(dir.join("nv.bin"), nv).unwrap();
    let layout = serde_json::json!({
        "schema": "raw-segments/v1",
        "arch": "arm32",
        "segments": [
            {"name": "MAIN", "file": "main.bin", "file_offset": 0, "load_addr": BASE, "size": main.len(), "kind": "code"},
            {"name": "META", "file": "meta.bin", "file_offset": 0, "load_addr": 0x40100000u64, "size": meta.len(), "kind": "metadata"},
            {"name": "NV", "file": "nv.bin", "file_offset": 0, "load_addr": 0x40200000u64, "size": nv.len(), "kind": "nv"}
        ]
    });
    let layout_path = dir.join("layout.json");
    std::fs::write(&layout_path, serde_json::to_string_pretty(&layout).unwrap()).unwrap();
    layout_path
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().expect("run rsleigh")
}

#[test]
fn raw_function_list_decompile_disasm_and_xrefs_json() {
    let dir = temp_dir("structured");
    let main = build_main_code().bytes;
    let main_path = dir.join("main.bin");
    std::fs::write(&main_path, &main).unwrap();
    let main_arg = main_path.to_str().unwrap();
    let base_hex = format!("{:#x}", BASE);

    // Function list JSON schema.
    let out = run(&[main_arg, "--raw", "arm32", "--base", &base_hex, "--json"]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list["schema"], "rsleigh.raw-functions/v1");
    assert_eq!(list["arch"], "ARM32");
    assert_eq!(list["function_count"], 2);
    let addrs: Vec<&str> = list["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["address"].as_str().unwrap())
        .collect();
    assert_eq!(addrs, ["0x40000000", "0x40000041"]);

    // ARM function decompilation JSON schema.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "0x40000000", "--json",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let decomp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(decomp["schema"], "rsleigh.raw-decompile/v1");
    let func = &decomp["functions"][0];
    assert_eq!(func["address"], "0x40000000");
    assert_eq!(func["status"], "ok");
    assert!(!func["pseudocode"].as_str().unwrap().is_empty());
    assert!(func["calls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c.as_str().unwrap_or("").contains("40000040")));

    // Thumb function selection through the odd parity bit.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "0x40000041", "--json",
    ]);
    assert!(out.status.success());
    let thumb: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(thumb["schema"], "rsleigh.raw-decompile/v1");
    assert_eq!(thumb["functions"][0]["address"], "0x40000041");
    assert_eq!(thumb["functions"][0]["status"], "ok");

    // Disassembly JSON schema and instruction cap.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "--disasm", "0x40000000", "--json",
        "--max-instructions", "2",
    ]);
    assert!(out.status.success());
    let disasm: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(disasm["schema"], "rsleigh.raw-disasm/v1");
    let insts = disasm["functions"][0]["instructions"].as_array().unwrap();
    assert_eq!(insts.len(), 2);
    assert_eq!(insts[0]["address"], "0x40000000");
    assert_eq!(insts[1]["address"], "0x40000004");
    assert!(insts[0]["disassembly"].as_str().unwrap().contains("stmdb"));
    assert!(insts[1]["disassembly"].as_str().unwrap().contains("bl"));

    // ARM32 xrefs JSON schema: BL call site to the Thumb function.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "--xrefs", "0x40000040", "--json",
    ]);
    assert!(out.status.success());
    let xrefs: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(xrefs["schema"], "rsleigh.raw-xrefs/v1");
    assert_eq!(xrefs["target"], "0x40000040");
    assert_eq!(xrefs["call_sites"], serde_json::json!(["0x40000004"]));
}

#[test]
fn raw_search_file_mixed_query_kinds_and_dedup() {
    let dir = temp_dir("search-file");
    let main = build_main_code().bytes;
    let main_len = main.len();
    let layout_path = write_layout(&dir, &main);
    let meta_len = std::fs::metadata(dir.join("meta.bin")).unwrap().len() as usize;
    let nv_len = std::fs::metadata(dir.join("nv.bin")).unwrap().len() as usize;
    let main_path = dir.join("main.bin");

    let queries = "# comment\n\
domains\tq_domain\tcheck.example.org\n\
domains\tq_domain_dup\tCHECK.EXAMPLE.ORG\n\
lateral\tq_lateral\tDUPLICATE_TOKEN\n\
domains\tq_dup_domain\tDUPLICATE_TOKEN\n\
sha256\tq_sha256\t00112233445566778899aabbccddeeff\n\
cert_md5\tq_cert\t00112233445566778899aabbccddeeff\n\
const\tq_const\t0xDEADBEEF\n\
radio_surface\tq_surf\tRADIO_SECRET_TOKEN\n\
domains\tq_meta\tsecret.example.com\n\
string\tq_nv\tNV_SECRET_STRING\n\
string\tq_miss\tdOeS-NoT-eXiSt\n";
    let query_path = dir.join("queries.tsv");
    std::fs::write(&query_path, queries).unwrap();
    let layout_arg = layout_path.to_str().unwrap();
    let query_arg = query_path.to_str().unwrap();
    let main_arg = main_path.to_str().unwrap();

    // Layout invocation without --raw: arch comes from the layout file and
    // metadata/NV segments are skipped.
    let out = run(&[
        main_arg, "--layout", layout_arg, "--search-file", query_arg, "--max-hits", "3",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let search: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(search["schema"], "rsleigh.raw-search/v1");
    assert_eq!(search["queries"], 10); // duplicate same-kind query collapsed
    assert_eq!(search["matched_queries"], 7);
    assert_eq!(search["max_hits_per_query"], 3);
    assert_eq!(
        search["total_bytes"].as_u64().unwrap() as usize,
        main_len + meta_len + nv_len
    );
    let results = search["results"].as_array().unwrap();
    assert_eq!(results.len(), 7);
    let ids: Vec<&str> = results.iter().map(|r| r["id"].as_str().unwrap()).collect();
    for expected in [
        "q_domain",
        "q_lateral",
        "q_dup_domain",
        "q_sha256",
        "q_cert",
        "q_const",
        "q_surf",
    ] {
        assert!(ids.contains(&expected), "missing result {expected}: {ids:?}");
    }
    assert!(!ids.contains(&"q_domain_dup"));
    assert!(!ids.contains(&"q_meta"));
    assert!(!ids.contains(&"q_nv"));
    assert!(!ids.contains(&"q_miss"));

    // String query is case-insensitive and resolves the MOVW/MOVT ref in ARM32.
    let domain = results
        .iter()
        .find(|r| r["id"] == "q_domain")
        .unwrap();
    assert_eq!(domain["kind"], "domains");
    assert_eq!(domain["pattern"], "check.example.org");
    assert_eq!(domain["match_count"], 1);
    let dom_match = &domain["matches"][0];
    assert_eq!(dom_match["segment"], "MAIN");
    let expected_va = BASE + build_main_code().check_offset as u64;
    assert_eq!(dom_match["match_at"], format!("{:#x}", expected_va));
    let refs = dom_match["refs"].as_array().unwrap();
    assert!(refs.iter().any(|r| {
        r["kind"] == "movw_movt" && r["addr"] == "0x40000020" && r["rd"] == 0
    }), "unexpected refs: {refs:?}");

    // Binary exact-byte queries match the payload independently of kind.
    for id in ["q_sha256", "q_cert"] {
        let res = results.iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(res["match_count"], 1);
        assert_eq!(res["matches"][0]["match_at"], "0x40000200");
        assert_eq!(res["matches"][0]["length"], 16);
    }
    let const_res = results.iter().find(|r| r["id"] == "q_const").unwrap();
    assert_eq!(const_res["kind"], "const");
    assert_eq!(const_res["matches"][0]["match_at"], "0x40000210");
    assert_eq!(const_res["matches"][0]["length"], 4);

    // Radio attack-surface query kinds are preserved independently.
    let surf = results.iter().find(|r| r["id"] == "q_surf").unwrap();
    assert_eq!(surf["kind"], "radio_surface");
    assert_eq!(surf["match_count"], 1);

    // Raw + base invocation also supports --search-file.
    let out = run(&[
        main_arg,
        "--raw",
        "arm32",
        "--base",
        &format!("{:#x}", BASE),
        "--search-file",
        query_arg,
        "--max-hits",
        "1",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let raw_search: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(raw_search["schema"], "rsleigh.raw-search/v1");
    assert_eq!(raw_search["matched_queries"], 7);
}

#[test]
fn raw_ioc_and_findings_ndjson_include_paths_and_skip_metadata() {
    let dir = temp_dir("ioc");
    let main = build_main_code().bytes;
    let main_path = dir.join("main.bin");
    std::fs::write(&main_path, &main).unwrap();
    let main_arg = main_path.to_str().unwrap();
    let base_hex = format!("{:#x}", BASE);

    // Raw JSON output mirrors native IOC shape and extracts absolute paths.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "--ioc", "--json",
    ]);
    assert!(out.status.success());
    let ioc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ioc["arch"], "ARM32");
    assert_eq!(ioc["binary"], "raw");
    let domains: Vec<&str> = ioc["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(domains.contains(&"check.example.org"));
    let urls: Vec<&str> = ioc["urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(urls.contains(&"http://update.example.com/shell"));
    let paths: Vec<&str> = ioc["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(paths.contains(&"/dev/block/by-name/modem"), "paths: {paths:?}");
    let ips: Vec<&str> = ioc["ips"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(ips.contains(&"192.168.178.17"));
    let emails: Vec<&str> = ioc["emails"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(emails.contains(&"user@example.org"));

    // Raw NDJSON output emits rsleigh.finding/v1 records for every IOC category.
    let out = run(&[
        main_arg, "--raw", "arm32", "--base", &base_hex, "--ioc", "--findings-ndjson",
    ]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid NDJSON record"))
        .collect();
    assert_eq!(records.len(), 5, "records: {records:?}");
    let kinds: Vec<&str> = records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    for kind in [
        "ioc.url",
        "ioc.ipv4",
        "ioc.domain",
        "ioc.path",
        "ioc.email",
    ] {
        assert!(kinds.contains(&kind), "missing {kind}: {kinds:?}");
    }
    for record in &records {
        assert_eq!(record["schema"], "rsleigh.finding/v1");
        assert_eq!(record["producer"], "ioc");
        assert_eq!(record["confidence"], "pattern");
        assert_eq!(record["stage"], "file");
        assert_eq!(record["arch"], "ARM32");
        assert_eq!(record["binary"], "raw");
        assert!(record["value"].as_str().is_some());
        assert!(record["summary"].as_str().unwrap().contains(": "));
    }
    assert!(records
        .iter()
        .any(|r| r["kind"] == "ioc.path" && r["value"] == "/dev/block/by-name/modem"));

    // Layout mode skips metadata/NV segments for raw IOC extraction too.
    let layout_path = write_layout(&dir, &main);
    let out = run(&[
        main_arg,
        "--layout",
        layout_path.to_str().unwrap(),
        "--ioc",
        "--json",
    ]);
    assert!(out.status.success());
    let layout_ioc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(layout_ioc["domains"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v.as_str() != Some("secret.example.com")));
    assert!(layout_ioc["urls"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v.as_str() != Some("nv.example.net")));
}

#[test]
fn raw_xor_strings_detects_encoded_string() {
    let dir = temp_dir("xor");
    let main = build_main_code().bytes;
    let main_path = dir.join("main.bin");
    std::fs::write(&main_path, &main).unwrap();
    let base_hex = format!("{:#x}", BASE);

    let out = run(&[
        main_path.to_str().unwrap(),
        "--raw",
        "arm32",
        "--base",
        &base_hex,
        "--xor-strings",
        "--json",
    ]);
    assert!(out.status.success());
    let decoded: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(decoded["arch"], "ARM32");
    assert_eq!(decoded["binary"], "raw");
    let entries = decoded["decoded"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| {
            e["key"] == "0xaa"
                && e["segment"] == "image"
                && e["offset"] == "0x40000240"
                && e["text"] == "http://xor.example.net/shell"
        }),
        "decoded entries: {entries:?}"
    );
}

#[test]
fn raw_vulnscan_ndjson_text_and_address_filters() {
    let dir = temp_dir("vulnscan");
    // Deterministic high-entropy image (>7.5 bits/byte) triggers the section
    // anomaly finding and exercises NDJSON/text rendering across raw modes.
    let mut state: u64 = 0x1234_5678_9ABC_DEF1;
    let mut image = Vec::with_capacity(1024);
    for _ in 0..1024 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        image.push((state & 0xFF) as u8);
    }
    let image_path = dir.join("random.bin");
    std::fs::write(&image_path, &image).unwrap();
    let image_arg = image_path.to_str().unwrap();

    // NDJSON records follow rsleigh.finding/v1 and include the entropy anomaly.
    let out = run(&[
        image_arg, "--raw", "arm32", "--base", "0x50000000", "--vulnscan", "--findings-ndjson",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let records: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid vulnscan NDJSON record"))
        .collect();
    let entropy = records
        .iter()
        .find(|r| r["summary"].as_str().unwrap_or("").contains("high-entropy"))
        .expect("high-entropy section finding");
    assert_eq!(entropy["schema"], "rsleigh.finding/v1");
    assert_eq!(entropy["kind"], "vulnerability.pattern");
    assert_eq!(entropy["producer"], "vulnscan");
    assert_eq!(entropy["confidence"], "heuristic");
    assert_eq!(entropy["stage"], "file");
    assert!(matches!(
        entropy["severity"].as_str(),
        Some("LOW") | Some("MED")
    ));
    assert_eq!(entropy["address"], "0x50000000");

    // Text mode prints the summary block and finding description.
    let out = run(&[
        image_arg, "--raw", "arm32", "--base", "0x50000000", "--vulnscan",
    ]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("=== Vulnerability Scan:"));
    assert!(text.contains("Summary:"));
    assert!(text.contains("high-entropy"));

    // --addresses and --address-file resolve requested functions.
    let out = run(&[
        image_arg,
        "--raw",
        "arm32",
        "--base",
        "0x50000000",
        "--vulnscan",
        "--addresses",
        "0x50000000",
        "--findings-ndjson",
    ]);
    assert!(out.status.success());
    assert!(!out.stdout.is_empty());

    let addr_file = dir.join("addresses.txt");
    std::fs::write(&addr_file, "0x50000000\n").unwrap();
    let out = run(&[
        image_arg,
        "--raw",
        "arm32",
        "--base",
        "0x50000000",
        "--vulnscan",
        "--address-file",
        addr_file.to_str().unwrap(),
        "--max-functions",
        "1",
        "--findings-ndjson",
    ]);
    assert!(out.status.success());
    assert!(!out.stdout.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
