//! End-to-end CLI integration tests for UEFI inspection, NVRAM, HII, extraction, and decompilation.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const RSLEIGH_BIN: &str = env!("CARGO_BIN_EXE_rsleigh");

fn scratch() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "rsleigh-agent-uefi-{}-{nonce}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run_json(args: &[&str], cwd: &Path) -> (i32, Value) {
    let output = Command::new(RSLEIGH_BIN)
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{args:?}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), value)
}

fn align_up(v: usize, align: usize) -> usize {
    let r = v % align;
    if r == 0 {
        v
    } else {
        v + (align - r)
    }
}

fn build_section(type_code: u8, payload: &[u8]) -> Vec<u8> {
    let total = 4 + payload.len();
    let mut out = Vec::with_capacity(align_up(total, 4));
    out.push((total & 0xFF) as u8);
    out.push(((total >> 8) & 0xFF) as u8);
    out.push(((total >> 16) & 0xFF) as u8);
    out.push(type_code);
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn build_ffs(guid: [u8; 16], ffs_type: u8, body: &[u8]) -> Vec<u8> {
    let total = 24 + body.len();
    let mut out = vec![0u8; total];
    out[0..16].copy_from_slice(&guid);
    out[18] = ffs_type;
    out[20] = (total & 0xFF) as u8;
    out[21] = ((total >> 8) & 0xFF) as u8;
    out[22] = ((total >> 16) & 0xFF) as u8;
    out[23] = 0xF8;
    out[24..].copy_from_slice(body);
    let hsum: u8 = out[..24]
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != 17 && i != 23)
        .fold(0u8, |a, (_, &b)| a.wrapping_add(b));
    out[16] = 0u8.wrapping_sub(hsum);
    out
}

fn build_fv(files: &[Vec<u8>]) -> Vec<u8> {
    let body: usize = files.iter().map(|f| align_up(f.len(), 8)).sum::<usize>() + 64;
    let total = align_up(0x48 + body, 0x1000);
    let blocks = (total / 0x1000) as u32;
    let mut buf = vec![0xFFu8; total];
    buf[0x00..0x48].fill(0);
    buf[0x10..0x20].copy_from_slice(&[
        0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d,
        0xd3,
    ]);
    buf[0x20..0x28].copy_from_slice(&(total as u64).to_le_bytes());
    buf[0x28..0x2C].copy_from_slice(b"_FVH");
    buf[0x2C..0x30].copy_from_slice(&0x0000_0800u32.to_le_bytes());
    buf[0x30..0x32].copy_from_slice(&0x0048u16.to_le_bytes());
    buf[0x37] = 2;
    buf[0x38..0x3C].copy_from_slice(&blocks.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
    let mut sum = 0u16;
    for off in (0..0x48).step_by(2) {
        sum = sum.wrapping_add(u16::from_le_bytes([buf[off], buf[off + 1]]));
    }
    buf[0x32..0x34].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    let mut cur = 0x48;
    for f in files {
        buf[cur..cur + f.len()].copy_from_slice(f);
        cur = align_up(cur + f.len(), 8);
    }
    buf
}

fn build_nvar(name: &[u8], data: &[u8]) -> Vec<u8> {
    let size = 10 + 16 + name.len() + 1 + data.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"NVAR");
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
    out.push(0x82);
    out.extend_from_slice(&[0x44; 16]);
    out.extend_from_slice(name);
    out.push(0);
    out.extend_from_slice(data);
    out
}

fn build_te_x64_ret() -> Vec<u8> {
    // Minimal 40-byte TE ("VZ") header + 1 section ".text" containing `xor eax, eax; ret`
    let mut out = vec![0u8; 40 + 40 + 16];
    out[0..2].copy_from_slice(b"VZ");
    out[2..4].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    out[4] = 1; // num_sections
    out[5..7].copy_from_slice(&40u16.to_le_bytes()); // stripped_size
    out[8..12].copy_from_slice(&0x1000u32.to_le_bytes()); // entry_rva
    out[12..16].copy_from_slice(&0x1000u32.to_le_bytes()); // base_of_code
    out[16..24].copy_from_slice(&0x0010_0000u64.to_le_bytes()); // image_base
    // section[0] at offset 40
    out[40..45].copy_from_slice(b".text");
    out[48..52].copy_from_slice(&16u32.to_le_bytes()); // virtual_size
    out[52..56].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual_address
    out[56..60].copy_from_slice(&16u32.to_le_bytes()); // raw_size
    out[60..64].copy_from_slice(&80u32.to_le_bytes()); // pointer_to_raw_data
    out[76..80].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXECUTE | READ
    // code at 80: 31 c0 c3 (xor eax, eax; ret)
    out[80..83].copy_from_slice(&[0x31, 0xC0, 0xC3]);
    out
}

#[test]
fn uefi_cli_modes_work_end_to_end_on_synthetic_firmware() {
    let root = scratch();
    let ui_sec = build_section(0x15, &[b'F', 0, b'c', 0, b'h', 0, b'T', 0, b'e', 0, 0, 0]);
    let te_sec = build_section(0x12, &build_te_x64_ret());
    let mut mod_body = ui_sec;
    mod_body.extend_from_slice(&te_sec);
    let peim = build_ffs([0x55; 16], 0x06, &mod_body);

    let mut image = build_fv(&[peim]);
    image.extend_from_slice(&build_nvar(b"Setup", &[0x01, 0x0F]));
    let fw_path = root.join("synth.rom");
    std::fs::write(&fw_path, &image).unwrap();
    let fw = fw_path.to_str().unwrap();

    // 1. uefi-inspect
    let (code, val) = run_json(&[fw, "--uefi-inspect", "--json"], &root);
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-inspect/v1");
    assert_eq!(val["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(val["modules"][0]["name"], "FchTe");
    assert_eq!(val["modules"][0]["container"], "TE");

    // 2. uefi-nvram + diff-with
    let mut image2 = image.clone();
    if let Some(pos) = image2.windows(5).position(|w| w == b"Setup") {
        image2[pos + 6] = 0xAA;
    }
    let fw2_path = root.join("synth2.rom");
    std::fs::write(&fw2_path, &image2).unwrap();
    let (code, nv) = run_json(
        &[fw, "--uefi-nvram", "--diff-with", fw2_path.to_str().unwrap(), "--json"],
        &root,
    );
    assert_eq!(code, 0, "{nv}");
    assert_eq!(nv["schema"], "rsleigh.uefi-nvram/v1");
    assert_eq!(nv["nvram"]["valid_entries"], 1);
    assert_eq!(nv["diff"]["modified"], 1);

    // 3. uefi-extract
    let ext_dir = root.join("extract");
    let (code, ext) = run_json(
        &[fw, "--uefi-extract", ext_dir.to_str().unwrap(), "--json"],
        &root,
    );
    assert_eq!(code, 0, "{ext}");
    assert_eq!(ext["schema"], "rsleigh.uefi-extract/v1");
    assert!(ext_dir.join("extract_manifest.json").exists());

    // 4. uefi-decompile (TE x86-64 module)
    let dec_dir = root.join("decompiled");
    let (code, dec) = run_json(
        &[fw, "--uefi-decompile", dec_dir.to_str().unwrap(), "--json"],
        &root,
    );
    assert_eq!(code, 0, "{dec}");
    assert_eq!(dec["schema"], "rsleigh.uefi-decompile/v1");
    assert_eq!(dec["decompile"]["modules_processed"], 1);
    assert!(dec_dir.join("firmware_manifest.json").exists());
    assert!(dec_dir.join("README.md").exists());
    assert!(dec_dir.join("PEI/FchTe/FchTe.asm").exists());
    assert!(dec_dir.join("PEI/FchTe/FchTe.c").exists());

    std::fs::remove_dir_all(root).unwrap();
}
