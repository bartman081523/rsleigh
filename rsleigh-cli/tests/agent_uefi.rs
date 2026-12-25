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
    out[5] = 0; // subsystem
    out[6..8].copy_from_slice(&40u16.to_le_bytes()); // stripped_size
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

// ---------------------------------------------------------------------------
// SDK: uefi-gpio integration tests
// ---------------------------------------------------------------------------

fn alderlake_pad_bytes(dw0: u32, dw1: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&dw0.to_le_bytes());
    out[4..8].copy_from_slice(&dw1.to_le_bytes());
    out
}

fn build_alderlake_tables_image() -> Vec<u8> {
    // Build a macro-faithful Alder Lake pad table:
    //   first 5 entries match ALDERLAKE_GPIO_SIGNATURE (modes 0,1,1,1,1; PLTRST)
    //   followed by 30 valid GPIO/NF1 pads using documented DW0/DW1 bit fields.
    // Upstream macro encodings (gpio_defs.h):
    //   PAD_CFG_NF(pad, NONE, PLTRST, NF1)  -> dw0=(1<<10)|(2<<30), dw1=0
    //   PAD_CFG_GPI_TRIG_OWN(pad, NONE, PLTRST, OFF, ACPI)
    //       -> dw0=(2<<25)|(1<<9)|(2<<30), dw1=0
    //   PAD_CFG_GPO(pad, 1, PLTRST)         -> dw0=(1<<0)|(1<<9)|(2<<30), dw1=0
    //   PAD_CFG_TERM_GPO(pad,1,DN_5K,PLTRST)-> dw0=(1<<0)|(1<<9)|(2<<30), dw1=(2<<10)
    let mut entries: Vec<[u8; 8]> = Vec::new();
    entries.push(alderlake_pad_bytes((0 << 10) | (2 << 30), 0));
    entries.push(alderlake_pad_bytes((0 << 10) | (2 << 30), 0)); // GPP_I0-style GPIO input
    for _ in 0..4 {
        entries.push(alderlake_pad_bytes((1 << 10) | (2 << 30), 0));
    }
    for i in 0..30u32 {
        // Mix of upstream macro shapes with per-pad IRQ select in DW1[7:0].
        let dw0 = if i % 3 == 0 {
            (2 << 25) | (1 << 9) | (2 << 30)
        } else if i % 3 == 1 {
            (1 << 10) | (2 << 30)
        } else {
            (i & 1) | (1 << 9) | (2 << 30)
        };
        let dw1 = i & 0x0F;
        entries.push(alderlake_pad_bytes(dw0, dw1));
    }
    let mut img = Vec::new();
    img.extend_from_slice(&[0xFF; 128]);
    for e in &entries {
        img.extend_from_slice(e);
    }
    img.extend_from_slice(&[0xFF; 64]);
    img
}

#[test]
fn uefi_gpio_alderlake_rejects_ascii_code_and_pointer_false_positives() {
    let root = scratch();
    // 1. ASCII text that previously passed the VGPIO heuristic (`WARN_INTER...`).
    let mut ascii_img = vec![0u8; 64];
    let text = b"WARN_INTERRUPT_SOURCE_PENDING_ALDERLAKE_GPIO_TABLE_TEST_STRING_0123456789ABCDEF";
    ascii_img.extend_from_slice(text);
    ascii_img.extend_from_slice(&[0u8; 64]);
    let ascii_path = root.join("ascii.rom");
    std::fs::write(&ascii_path, &ascii_img).unwrap();
    let (code, val) = run_json(
        &[ascii_path.to_str().unwrap(), "--uefi-gpio", "--platform", "alderlake", "--json"],
        &root,
    );
    assert_eq!(code, 2, "{val}");
    assert_eq!(val["status"], "partial");
    assert!(val["tables"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["limitations"].as_array().unwrap().len() >= 1, "{val}");

    // 2. x86-64 code bytes and pointer table.
    let mut code_img = Vec::new();
    // Typical x86-64 prologue/code patterns.
    code_img.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x53, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x45, 0x08, 0xC9, 0xC3]);
    for i in 0..64u32 {
        code_img.extend_from_slice(&(0xfed8_0000u32 + i * 0x100).to_le_bytes());
    }
    code_img.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let code_path = root.join("code.rom");
    std::fs::write(&code_path, &code_img).unwrap();
    let (code, val) = run_json(
        &[code_path.to_str().unwrap(), "--uefi-gpio", "--platform", "alderlake", "--json"],
        &root,
    );
    assert_eq!(code, 2, "{val}");
    assert!(val["tables"].as_array().unwrap().is_empty(), "{val}");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_alderlake_detects_synthetic_table_and_header() {
    let root = scratch();
    let rom = root.join("al.rom");
    std::fs::write(&rom, build_alderlake_tables_image()).unwrap();
    let rom_s = rom.to_str().unwrap();
    let (code, val) = run_json(&[rom_s, "--uefi-gpio", "--platform", "alderlake", "--json"], &root);
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-gpio/v1");
    assert_eq!(val["platform"], "alderlake");
    assert_eq!(val["status"], "ok");
    let tables = val["tables"].as_array().unwrap();
    assert!(!tables.is_empty(), "{val}");
    assert!(val["merged_pads"].as_array().unwrap().len() >= 30, "{val}");
    let header = val["coreboot_header"].as_str().unwrap();
    assert!(header.contains("Generated by bios2gpio tool"), "{header}");
    assert!(header.contains("static const struct pad_config gpio_table[]"), "{header}");
    assert!(header.contains("PAD_CFG_"), "{header}");

    // auto selects alderlake on this image
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "alderlake");

    // invalid platform value must be rejected as invalid_value
    let (code, err) = run_json(&[rom_s, "--uefi-gpio", "--platform", "bogus", "--json"], &root);
    assert_eq!(code, 1, "{err}");
    assert_eq!(err["error_code"], "invalid_value", "{err}");

    std::fs::remove_dir_all(root).unwrap();
}

fn fsp_pad_bytes(pad: u32, lo: u32, hi: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&pad.to_le_bytes());
    out[4..8].copy_from_slice(&lo.to_le_bytes());
    out[8..12].copy_from_slice(&hi.to_le_bytes());
    out
}

fn build_fsp_gpio_image() -> Vec<u8> {
    // Real V1.H field shapes decoded from E7D25IMS.1H0 main FSP table:
    //   GPP_A0..A7 NF1 PLTRST NONE: lo=0x05000483 hi=0x1
    //   GPP_B15 GPIO IN PLTRST:     lo=0x050005e1 hi=0x1
    //   GPP_C2  NF1 PLTRST:         lo=0x05000063 hi=0x1
    //   GPP_F1  GPIO IN_INV SCI+EDGE DEEP (locked): lo=0x03348da1 hi=0x601
    //   GPP_G7  GPIO IN_INV SCI+EDGE PLTRST UP_20K (locked): lo=0x05348da1 hi=0x619
    //   GPD12   GPIO OUT high RSMRST DN_5K: lo=0x010062e1 hi=0x5
    let mut entries: Vec<[u8; 12]> = Vec::new();
    for pin in 0..8u32 {
        entries.push(fsp_pad_bytes(
            (0x08 << 24) | (0x0a << 16) | pin,
            0x0500_0483,
            0x1,
        ));
    }
    entries.push(fsp_pad_bytes(0x0805_000f, 0x0500_05e1, 0x1)); // GPP_B15
    entries.push(fsp_pad_bytes(0x080b_0002, 0x0500_0063, 0x1)); // GPP_C2
    entries.push(fsp_pad_bytes(0x0810_0001, 0x0334_8da1, 0x601)); // GPP_F1
    entries.push(fsp_pad_bytes(0x0806_0007, 0x0534_8da1, 0x619)); // GPP_G7
    entries.push(fsp_pad_bytes(0x0808_000c, 0x0100_62e1, 0x5)); // GPD12

    let mut img = vec![0xFFu8; 96];
    for e in &entries {
        img.extend_from_slice(e);
    }
    img.extend_from_slice(&[0xFFu8; 64]);
    img
}

#[test]
fn uefi_gpio_fsp_backend_detects_table_and_converts_to_coreboot_macros() {
    let root = scratch();
    let rom = root.join("fsp.rom");
    std::fs::write(&rom, build_fsp_gpio_image()).unwrap();
    let rom_s = rom.to_str().unwrap();
    let (code, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "alderlake-fsp", "--json"],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-gpio/v1");
    assert_eq!(val["platform"], "alderlake-fsp");
    assert_eq!(val["status"], "ok");
    let tables = val["tables"].as_array().unwrap();
    assert!(!tables.is_empty(), "{val}");
    assert_eq!(tables[0]["role"], "main");
    assert_eq!(tables[0]["entry_count"], 13, "{val}");
    assert_eq!(tables[0]["offset"], 96, "{val}");
    assert_eq!(val["total_valid_entries"], 13, "{val}");
    assert_eq!(val["rejected_candidates"], 0, "{val}");
    let merged = val["merged_pads"].as_array().unwrap();
    assert_eq!(merged.len(), 13, "{val}");
    let gpd12 = merged.iter().find(|p| p["name"] == "GPD12").unwrap();
    assert_eq!(gpd12["mode"], "GPIO");
    assert_eq!(gpd12["direction"], "OUT");
    assert_eq!(gpd12["output_value"], 1);
    assert_eq!(gpd12["reset"], "RSMRST");
    assert_eq!(gpd12["termination"], "DN_5K");
    let gpp_f1 = merged.iter().find(|p| p["name"] == "GPP_F1").unwrap();
    assert_eq!(gpp_f1["interrupt"], "SCI");
    assert_eq!(gpp_f1["trigger"], "EDGE_SINGLE");
    assert_eq!(gpp_f1["rx_invert"], true);
    assert_eq!(gpp_f1["reset"], "DEEP");
    assert_eq!(gpp_f1["lock"], "PAD_CONFIG");
    let header = val["coreboot_header"].as_str().unwrap();
    assert!(header.contains("static const struct pad_config gpio_table[]"), "{header}");
    assert!(
        header.contains("PAD_CFG_GPO_GPIO_DRIVER(GPD12, 1, RSMRST, DN_5K)")
            || header.contains("PAD_CFG_TERM_GPO(GPD12, 1, DN_5K, RSMRST)"),
        "{header}"
    );
    assert!(header.contains("PAD_CFG_NF(GPP_A0, NONE, PLTRST, NF1)"), "{header}");
    assert!(
        header.contains("_PAD_CFG_STRUCT_LOCK(GPP_F1,")
            || header.contains("PAD_CFG_GPI_SCI(GPP_F1, NONE, DEEP, EDGE_SINGLE, INVERT)"),
        "{header}"
    );

    // `auto` picks the FSP backend on an FSP-only image.
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "alderlake-fsp");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_fsp_backend_rejects_noise_as_partial() {
    let root = scratch();
    let mut noise = Vec::new();
    noise.extend_from_slice(b"NOT A GPIO TABLE 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    for i in 0..12u32 {
        // Pad-like prefix but invalid FSP field values.
        noise.extend_from_slice(&fsp_pad_bytes(
            (0x08 << 24) | (0x0a << 16) | i,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
        ));
    }
    let rom = root.join("noise.rom");
    std::fs::write(&rom, &noise).unwrap();
    let (code, val) = run_json(
        &[rom.to_str().unwrap(), "--uefi-gpio", "--platform", "alderlake-fsp", "--json"],
        &root,
    );
    assert_eq!(code, 2, "{val}");
    assert_eq!(val["status"], "partial");
    assert!(val["tables"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["limitations"].as_array().unwrap().len() >= 1, "{val}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_amd_sb800_reports_evidence_and_limitations() {
    let root = scratch();
    // Build a minimal x86-64 TE image containing:
    //   mov ecx, 0xfed801a7
    //   mov edx, 1
    //   mov r8, 0x10
    //   mov r9, 0x20
    //   mov rax, 0x1000
    //   call rax
    //   ret
    let mut code = Vec::<u8>::new();
    // mov ecx, imm32: b9 a7 01 d8 fe
    code.extend_from_slice(&[0xB9, 0xA7, 0x01, 0xD8, 0xFE]);
    // mov edx, 1: ba 01 00 00 00
    code.extend_from_slice(&[0xBA, 0x01, 0x00, 0x00, 0x00]);
    // mov r8d, 0x10: 41 b8 10 00 00 00
    code.extend_from_slice(&[0x41, 0xB8, 0x10, 0x00, 0x00, 0x00]);
    // mov r9d, 0x20: 41 b9 20 00 00 00
    code.extend_from_slice(&[0x41, 0xB9, 0x20, 0x00, 0x00, 0x00]);
    // direct call rel32 to 0x1000 (image_base+0x1000 = .text start at offset 0x80):
    // e8 e3 fe ff ff -> target ip + 5 + rel = 0x00100000 + 0x80 + 5 - 0x11d = ...
    // Simpler: call to next-insn+0x10 (within .text, target != 0).
    code.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
    // ret: c3
    code.push(0xC3);

    let te = build_te_x64_ret();
    // Rebuild TE with custom code section payload.
    let mut te2 = te.clone();
    // In build_te_x64_ret, raw_size=16, pointer=80; patch code bytes in place.
    // Set raw_size to code len
    te2[56..60].copy_from_slice(&(code.len() as u32).to_le_bytes());
    if te2.len() < 80 + code.len() {
        te2.resize(80 + code.len(), 0);
    }
    te2[80..80 + code.len()].copy_from_slice(&code);
    // Also add a direct MMIO memory write: mov byte ptr [0xfed801a8], 0x55 (c6 05 ..) not simple; skip.

    let te_sec = build_section(0x12, &te2);
    let mod_body = te_sec;
    let peim = build_ffs([0x66; 16], 0x06, &mod_body);
    let image = build_fv(&[peim]);
    let rom = root.join("amd.rom");
    std::fs::write(&rom, &image).unwrap();
    let rom_s = rom.to_str().unwrap();
    let (code_exit, val) = run_json(&[rom_s, "--uefi-gpio", "--platform", "amd-sb800", "--json"], &root);
    assert_eq!(code_exit, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-gpio/v1");
    assert_eq!(val["platform"], "amd-sb800");
    assert_eq!(val["status"], "ok");
    assert!(val["modules_scanned"].as_u64().unwrap() >= 1);
    let consts = val["acpi_mmio_constants"].as_array().unwrap();
    assert!(
        consts.iter().any(|c| c.as_str() == Some("0xfed801a7")),
        "{consts:?}"
    );
    let calls = val["helper_calls"].as_array().unwrap();
    assert!(
        calls.iter().any(|c| c["ecx_address"] == "0xfed801a7"),
        "{calls:?}"
    );
    let gpio_pins = val["gpio_pins"].as_array().unwrap();
    assert!(
        gpio_pins.iter().any(|p| p["pin"] == 167 || p["offset"] == "0xa7"),
        "{gpio_pins:?}"
    );
    assert!(val["limitations"].is_array());

    std::fs::remove_dir_all(root).unwrap();
}

fn build_te_with_code(code: &[u8]) -> Vec<u8> {
    let mut te = build_te_x64_ret();
    te[56..60].copy_from_slice(&(code.len() as u32).to_le_bytes());
    if te.len() < 80 + code.len() {
        te.resize(80 + code.len(), 0);
    }
    te[80..80 + code.len()].copy_from_slice(code);
    te
}

fn build_fv_with_te_code(guid: [u8; 16], code: &[u8]) -> Vec<u8> {
    let te = build_te_with_code(code);
    let te_sec = build_section(0x12, &te);
    let peim = build_ffs(guid, 0x06, &te_sec);
    build_fv(&[peim])
}

#[test]
fn uefi_gpio_skylake_fsp_layout_and_reset_map() {
    let root = scratch();
    let mut img = vec![0xFFu8; 96];
    // Legacy 0x02 encoding: GPP_A0..A7, NF1, PLTRST (SKL GPP chipset 10b).
    // SKL layout: mode[3:0], own[5:4], dir[10:6], out[12:11],
    // intr[20:13], pwr[24:21], elec[31:25] (term[4:0], tol[6:5]);
    // CfgHi: lock[2:0], other[4:3], rsvd[31:5].
    let nf1_pltrst_lo = 3u32 | (1 << 4) | (5 << 21) | (1 << 25);
    for pin in 0..8u32 {
        img.extend_from_slice(&fsp_pad_bytes(
            (0x02 << 24) | (0x00 << 16) | pin,
            nf1_pltrst_lo,
            0,
        ));
    }
    // GPD0: GPIO, pwr=7 -> SKL GPD RSMRST (11b).
    let gpd0_lo = 1u32 | (1 << 4) | (7 << 21) | (1 << 25);
    img.extend_from_slice(&fsp_pad_bytes(0x0207_0000, gpd0_lo, 0));
    // Invalid: pwr=7 (RSMRST) is reserved on GPP under the SKL reset map.
    img.extend_from_slice(&[0u8; 20]);
    img.extend_from_slice(&fsp_pad_bytes(
        0x0201_0000,
        1u32 | (1 << 4) | (7 << 21) | (1 << 25),
        0,
    ));
    img.extend_from_slice(&[0xFFu8; 32]);
    let rom = root.join("skl.rom");
    std::fs::write(&rom, &img).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "skylake-fsp", "--json"],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["platform"], "skylake-fsp");
    assert_eq!(val["tables"][0]["entry_count"], 9, "{val}");
    assert_eq!(val["total_valid_entries"], 9, "{val}");
    assert_eq!(val["rejected_candidates"], 1, "{val}");
    let pads = val["merged_pads"].as_array().unwrap();
    let a0 = pads.iter().find(|p| p["name"] == "GPP_A0").unwrap();
    assert_eq!(a0["mode"], "NF1");
    assert_eq!(a0["reset"], "PLTRST");
    let gpd0 = pads.iter().find(|p| p["name"] == "GPD0").unwrap();
    assert_eq!(gpd0["reset"], "RSMRST");
    let header = val["coreboot_header"].as_str().unwrap();
    assert!(header.contains("skylake-fsp"), "{header}");
    assert!(
        header.contains("PAD_CFG_NF(GPP_A0, NONE, PLTRST, NF1)"),
        "{header}"
    );

    // Auto detection picks the Skylake layout for SKL-shaped records.
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "skylake-fsp");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_coffeelake_fsp_nf5_and_lock_enums() {
    let root = scratch();
    let mut img = vec![0xFFu8; 96];
    // CoffeeLake layout: mode[4:0], own[6:5], dir[12:7], out[14:13],
    // intr[23:15], pwr[31:24]; CfgHi: elec[8:0], lock[12:9],
    // other[21:13], rsvd[31:22]. No tolerance enum: elec[8:5] must be 0.
    // NF5 (0xB), pwr=1 (ResumeReset -> RSMRST), lock=1 (PadConfigLock).
    let lo = 0x0bu32 | (1 << 5) | (1 << 24);
    let hi = 1u32 | (1 << 9);
    for pin in 0..8u32 {
        img.extend_from_slice(&fsp_pad_bytes(
            (0x02 << 24) | (0x00 << 16) | pin,
            lo,
            hi,
        ));
    }
    // GPP_B0: GPIO, pwr=1 (RSMRST), lock=0xC (OutputStateUnlock).
    img.extend_from_slice(&fsp_pad_bytes(
        (0x02 << 24) | (0x01 << 16),
        1u32 | (1 << 5) | (1 << 24),
        1u32 | (0xc << 9),
    ));
    img.extend_from_slice(&[0xFFu8; 32]);
    let rom = root.join("cfl.rom");
    std::fs::write(&rom, &img).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "coffeelake-fsp", "--json"],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["platform"], "coffeelake-fsp");
    assert_eq!(val["tables"][0]["entry_count"], 9, "{val}");
    let pads = val["merged_pads"].as_array().unwrap();
    let a0 = pads.iter().find(|p| p["name"] == "GPP_A0").unwrap();
    assert_eq!(a0["mode"], "NF5");
    assert_eq!(a0["reset"], "RSMRST");
    assert_eq!(a0["lock"], "PAD_CONFIG_LOCK");
    let b0 = pads.iter().find(|p| p["name"] == "GPP_B0").unwrap();
    assert_eq!(b0["lock"], "OUTPUT_STATE_UNLOCK");
    let header = val["coreboot_header"].as_str().unwrap();
    assert!(header.contains("NF5"), "{header}");
    assert!(header.contains("PAD_LOCK(LOCK_CONFIG)"), "{header}");
    assert!(header.contains("lock=OUTPUT_STATE_UNLOCK"), "{header}");

    // NF5 is exclusive to Coffee/Comet/Ice Lake, so auto selects CoffeeLake.
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "coffeelake-fsp");

    // Tolerance bits are reserved for the 9-bit ElectricalConfig CFL layout.
    let mut tol_img = vec![0xFFu8; 32];
    for pin in 0..8u32 {
        tol_img.extend_from_slice(&fsp_pad_bytes(
            (0x02 << 24) | (0x00 << 16) | pin,
            lo,
            0x21,
        ));
    }
    tol_img.extend_from_slice(&[0xFFu8; 32]);
    let tol_rom = root.join("cfl_tol.rom");
    std::fs::write(&tol_rom, &tol_img).unwrap();
    let (code, tol_val) = run_json(
        &[
            tol_rom.to_str().unwrap(),
            "--uefi-gpio",
            "--platform",
            "coffeelake-fsp",
            "--json",
        ],
        &root,
    );
    assert_eq!(code, 2, "{tol_val}");
    assert!(tol_val["tables"].as_array().unwrap().is_empty());
    assert!(tol_val["rejected_candidates"].as_u64().unwrap() >= 8);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_icelake_fsp_nf6_mode() {
    let root = scratch();
    let mut img = vec![0xFFu8; 96];
    let lo = 0x0du32 | (1 << 5) | (1 << 24);
    let hi = 1u32 | (1 << 9); // lock=1 (PadConfigLock on ICL)
    for pin in 0..8u32 {
        img.extend_from_slice(&fsp_pad_bytes(
            (0x02 << 24) | (0x00 << 16) | pin,
            lo,
            hi,
        ));
    }
    img.extend_from_slice(&[0xFFu8; 32]);
    let rom = root.join("icl.rom");
    std::fs::write(&rom, &img).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "icelake-fsp", "--json"],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["platform"], "icelake-fsp");
    let pads = val["merged_pads"].as_array().unwrap();
    let a0 = pads.iter().find(|p| p["name"] == "GPP_A0").unwrap();
    assert_eq!(a0["mode"], "NF6");
    assert_eq!(a0["reset"], "RSMRST");
    let header = val["coreboot_header"].as_str().unwrap();
    assert!(header.contains("PAD_FUNC(NF6)"), "{header}");
    assert!(header.contains("PAD_RESET(RSMRST)"), "{header}");
    assert!(header.contains("PAD_LOCK(LOCK_CONFIG)"), "{header}");
    assert!(header.contains("icelake-fsp"), "{header}");

    // NF6 is exclusive to IceLake, so auto selects icelake-fsp.
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "icelake-fsp");

    std::fs::remove_dir_all(root).unwrap();
}

fn amd_helper_mmio_call(addr: u32, width: u32, r9: u32, out: &mut Vec<u8>) {
    // mov ecx, addr
    out.push(0xB9);
    out.extend_from_slice(&addr.to_le_bytes());
    // mov edx, width
    out.push(0xBA);
    out.extend_from_slice(&width.to_le_bytes());
    // mov r9d, r9
    out.extend_from_slice(&[0x41, 0xB9]);
    out.extend_from_slice(&r9.to_le_bytes());
    // call rel32
    out.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
}

#[test]
fn uefi_gpio_amd_banked_and_remote_gpio_blocks() {
    let root = scratch();
    let mut code = Vec::new();
    // block 0x15 (gpio0) offset 0x14 -> pin 5, helper RMW OR 0x800000
    amd_helper_mmio_call(0xfed8_1514, 3, 0x0080_0000, &mut code);
    // block 0x17 (gpio_bank2) offset 0x1c -> pin 128 + 7 = 135
    amd_helper_mmio_call(0xfed8_171c, 4, 0x0000_0000, &mut code);
    // block 0x12 (remote_gpio) control offset 0x10 -> pin 256 + 4 = 260
    amd_helper_mmio_call(0xfed8_1210, 4, 0x0000_0000, &mut code);
    // block 0x12 remote mux offset 0xC5 -> pin 256 + 5 = 261
    amd_helper_mmio_call(0xfed8_12c5, 1, 0x0000_0001, &mut code);
    // block 0x0D (iomux) offset 0x6B -> banked byte index pin 107
    amd_helper_mmio_call(0xfed8_0d6b, 1, 0x0000_0002, &mut code);
    code.push(0xC3);

    let image = build_fv_with_te_code([0x77; 16], &code);
    let rom = root.join("amd_banked.rom");
    std::fs::write(&rom, &image).unwrap();
    let rom_s = rom.to_str().unwrap();
    let (code_exit, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "amd-sb800", "--json"],
        &root,
    );
    assert_eq!(code_exit, 0, "{val}");
    assert_eq!(val["platform"], "amd-sb800");
    let blocks = val["blocks"].as_object().unwrap();
    assert!(blocks.contains_key("gpio0"), "{val}");
    assert!(blocks.contains_key("gpio_bank2"), "{val}");
    assert!(blocks.contains_key("remote_gpio"), "{val}");
    assert!(blocks.contains_key("iomux"), "{val}");

    let banked = val["banked_gpio_pins"].as_array().unwrap();
    assert!(
        banked
            .iter()
            .any(|p| p["pin"] == 5 && p["offset"] == "0x14"),
        "{banked:?}"
    );
    assert!(
        banked
            .iter()
            .any(|p| p["pin"] == 135 && p["offset"] == "0x1c"),
        "{banked:?}"
    );

    let remote = val["remote_gpio_pins"].as_array().unwrap();
    assert!(
        remote
            .iter()
            .any(|p| p["pin"] == 260 && p["offset"] == "0x10"),
        "{remote:?}"
    );
    assert!(
        remote
            .iter()
            .any(|p| p["pin"] == 261 && p["offset"] == "0xc5"),
        "{remote:?}"
    );

    let iomux = val["iomux_pins"].as_array().unwrap();
    assert!(
        iomux
            .iter()
            .any(|p| p["pin"] == 107 && p["offset"] == "0x6b"),
        "{iomux:?}"
    );

    std::fs::remove_dir_all(root).unwrap();
}


// ---------------------------------------------------------------------------
// SDK: firmware-params integration tests
// ---------------------------------------------------------------------------

fn build_vbt_blob() -> Vec<u8> {
    // Minimal valid VBT: header (48 bytes) + BIOS_DATA_BLOCK header (22) +
    // one vbios_data block (id=254, size=233) with signon/copyright.
    let vbt_len = 48 + 22 + 3 + 233;
    let mut vbt = vec![0u8; vbt_len];
    vbt[0..20].fill(b' ');
    vbt[0..9].copy_from_slice(b"$VBT TEST");
    vbt[20..22].copy_from_slice(&100u16.to_le_bytes()); // version
    vbt[22..24].copy_from_slice(&48u16.to_le_bytes()); // header_size
    vbt[24..26].copy_from_slice(&(vbt_len as u16).to_le_bytes()); // vbt_size
    vbt[28..32].copy_from_slice(&48u32.to_le_bytes()); // bdb_offset
    vbt[48..64].copy_from_slice(b"BIOS_DATA_BLOCK ");
    vbt[48 + 16..48 + 18].copy_from_slice(&100u16.to_le_bytes()); // bdb_version
    vbt[48 + 18..48 + 20].copy_from_slice(&22u16.to_le_bytes()); // bdb_header_size
    vbt[48 + 20..48 + 22].copy_from_slice(&(22u16 + 3 + 233).to_le_bytes()); // bdb_size
    let block = &mut vbt[48 + 22..];
    block[0] = 254; // vbios_data
    block[1..3].copy_from_slice(&233u16.to_le_bytes());
    let data = &mut block[3..];
    data[0] = 0x00;
    data[1] = 0x64;
    data[2] = 0x01;
    data[8..8 + 17].copy_from_slice(b"Test Signon Build");
    data[163..163 + 17].copy_from_slice(b"Test Copyright OK");
    vbt
}

fn build_hda_table() -> Vec<u8> {
    // 4-word verb groups: subsystem 0x720..0x723 for codec 0 node 1,
    // reset 0x7ff for codec 0 node 0, and two pin groups (0x11, 0x12).
    let mut out = Vec::new();
    let mut push_group = |node: u8, verb_base: u16, value: u32| {
        for i in 0..4u32 {
            let w = (0u32 << 28) | ((node as u32) << 20) | (((verb_base + i as u16) as u32) << 8)
                | ((value >> (8 * i)) & 0xFF);
            out.extend_from_slice(&w.to_le_bytes());
        }
    };
    push_group(1, 0x720, 0x14629d25);
    push_group(0x11, 0x71c, 0x4037d540);
    push_group(0x12, 0x71c, 0x41111110);
    push_group(0x14, 0x71c, 0x01014010);
    // Reset verb 0x7ff repeats for all 4 words (value 0).
    for _ in 0..4 {
        out.extend_from_slice(&0x17ff00u32.to_le_bytes());
    }
    // Real codec vendor/device near the table: 0x10ec0897.
    out.extend_from_slice(&0x10ec0897u32.to_le_bytes());
    out
}

fn build_fsp_header() -> Vec<u8> {
    // FSPH header (80 bytes): spec 35, hrev 6, id $RPLFSP$, size 0x160000,
    // base 0xffd80000, image_attribute 3, component_attribute 0x2003 (FSPM).
    let mut out = vec![0u8; 80];
    out[0..4].copy_from_slice(b"FSPH");
    out[4..8].copy_from_slice(&80u32.to_le_bytes());
    out[10] = 35;
    out[11] = 6;
    out[12..16].copy_from_slice(&0x0c00d450u32.to_le_bytes());
    out[16..24].copy_from_slice(b"$RPLFSP$");
    out[24..28].copy_from_slice(&0x160000u32.to_le_bytes());
    out[28..32].copy_from_slice(&0xffd80000u32.to_le_bytes());
    out[32..34].copy_from_slice(&3u16.to_le_bytes());
    out[34..36].copy_from_slice(&0x2003u16.to_le_bytes());
    out
}

#[test]
fn firmware_params_extracts_vbt_hda_smbios_fsp_on_synthetic_image() {
    let root = scratch();
    let mut image = Vec::new();
    let vbt = build_vbt_blob();
    image.extend_from_slice(&vbt);
    while image.len() % 4 != 0 {
        image.push(0);
    }
    image.extend_from_slice(&[0u8; 32]);
    image.extend_from_slice(&build_hda_table());
    image.extend_from_slice(&[0u8; 32]);
    image.extend_from_slice(&build_fsp_header());
    image.extend_from_slice(b"PRO Z690-A WIFI DDR4(MS-7D25)\0");
    let mut sm3 = vec![0u8; 24];
    sm3[0..5].copy_from_slice(b"_SM3_");
    sm3[5] = 0; // checksum placeholder
    sm3[6] = 0x18; // entry-point length
    sm3[7] = 3; // major
    sm3[8] = 6; // minor
    sm3[9] = 0; // docrev
    sm3[10] = 3; // entry-point revision
    sm3[11] = 0;
    image.extend_from_slice(&sm3);
    let rom = root.join("params.rom");
    std::fs::write(&rom, &image).unwrap();
    let rom_s = rom.to_str().unwrap();
    let (code, val) = run_json(&[rom_s, "--firmware-params", "--json"], &root);
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.firmware-params/v1");
    assert_eq!(val["status"], "ok");
    assert_eq!(val["vbt"].as_array().unwrap().len(), 1, "{val}");
    assert_eq!(val["vbt"][0]["version"], 100, "{val}");
    assert_eq!(val["vbt"][0]["block_count"], 1, "{val}");
    // HDA cluster: subsystem + reset + 3 pin groups.
    assert_eq!(val["hda_subsystems"].as_array().unwrap().len(), 1);
    assert_eq!(val["hda_subsystems"][0]["subsystem_id"], 0x14629d25u32);
    assert_eq!(val["hda_resets"].as_array().unwrap().len(), 1);
    assert_eq!(val["hda_pin_configs"].as_array().unwrap().len(), 3);
    assert!(val["hda_codec_ids"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["vendor_id"] == 0x10ecu32 && c["device_id"] == 0x0897u32));
    // SMBIOS entry point + board string.
    assert!(!val["smbios_entry_points"].as_array().unwrap().is_empty());
    assert!(val["smbios_strings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["value"].as_str() == Some("PRO Z690-A WIFI DDR4(MS-7D25)")));
    // FSP.
    assert_eq!(val["fsp"].as_array().unwrap().len(), 1);
    assert_eq!(val["fsp"][0]["image_id"], "$RPLFSP$");
    assert_eq!(val["fsp"][0]["component_type"], "FSPM");
    assert_eq!(val["fsp"][0]["component_release"], true);
    assert_eq!(val["fsp"][0]["component_official"], true);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn firmware_params_rejects_noise_and_reports_partial_when_empty() {
    let root = scratch();
    // Random-looking bytes: ASCII crypto names, isolated 0x7ff constants,
    // an invalid FSPH signature and a fake SMBIOS template without board data.
    let mut noise = Vec::new();
    noise.extend_from_slice(b"AES-128-ECB\0AES-256-CBC\0MS-DOS\0");
    for _ in 0..8 {
        let w = 0x0017ff00u32; // reset-like constant without table
        noise.extend_from_slice(&w.to_le_bytes());
    }
    noise.extend_from_slice(b"FSPH");
    noise.extend_from_slice(&[0u8; 64]);
    let rom = root.join("noise.rom");
    std::fs::write(&rom, &noise).unwrap();
    let (code, val) = run_json(&[rom.to_str().unwrap(), "--firmware-params", "--json"], &root);
    assert_eq!(code, 2, "{val}");
    assert_eq!(val["status"], "partial");
    assert!(val["vbt"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["hda_pin_configs"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["smbios_strings"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["fsp"].as_array().unwrap().is_empty(), "{val}");
    assert!(!val["limitations"].as_array().unwrap().is_empty(), "{val}");

    std::fs::remove_dir_all(root).unwrap();
}

// ---------------------------------------------------------------------------
// AMD APCB v2/v3/TOKN + auto-detection + banked indexed GPIO tests
// ---------------------------------------------------------------------------

fn build_apcb_v3_with_tokn() -> Vec<u8> {
    // Minimal APCB v3 container: `APCB` + ver 0x80 + hdr_size 0x30 + total.
    // Blocks start at +0x20: BCBA wrapper -> TOKN with 2 token entries.
    let tokn_entries: Vec<u8> = {
        let mut v = Vec::new();
        // entry 1: gid 0x3000, type 0, size 16, flags 0 + 8-byte payload
        v.extend_from_slice(&0x3000u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&16u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&[0x02, 0x01, 0x08, 0x10, 0x04, 0x00, 0xff, 0xff]);
        // entry 2: gid 0x3000, type 1, size 24, flags 1 + 16-byte payload
        v.extend_from_slice(&0x3000u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&24u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&[0x02, 0x01, 0x08, 0x04, 0x04, 0x00, 0xff, 0xff]);
        v.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        v
    };
    let tokn_size = (16 + tokn_entries.len()) as u32;
    let mut tokn = Vec::new();
    tokn.extend_from_slice(b"TOKN");
    tokn.extend_from_slice(&0x3000u16.to_le_bytes());
    tokn.extend_from_slice(&0x0010u16.to_le_bytes());
    tokn.extend_from_slice(&1u32.to_le_bytes());
    tokn.extend_from_slice(&tokn_size.to_le_bytes());
    tokn.extend_from_slice(&tokn_entries);

    let mut bcba = Vec::new();
    bcba.extend_from_slice(b"BCBA"); // 4-byte marker followed directly by sub-block
    bcba.extend_from_slice(&tokn);

    let total = 0x20 + bcba.len();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(b"APCB");
    out[4..6].copy_from_slice(&0x80u16.to_le_bytes()); // v3
    out[6..8].copy_from_slice(&0x30u16.to_le_bytes()); // hdr size
    out[8..12].copy_from_slice(&(total as u32).to_le_bytes());
    out[0x20..].copy_from_slice(&bcba);
    out
}

#[test]
fn uefi_gpio_amd_apcb_v3_tokn_parser_and_auto_detection() {
    let root = scratch();
    let mut rom_bytes = build_apcb_v3_with_tokn();
    // Add a TE module named AmdTest.efi (via FFS) containing no MMIO accesses;
    // the APCB block alone must make `auto` select amd-sb800.
    let te_sec = build_section(0x12, &build_te_x64_ret());
    let peim = build_ffs([0x88; 16], 0x06, &te_sec);
    let fv = build_fv(&[peim]);
    rom_bytes.extend_from_slice(&fv);

    let rom = root.join("amd_apcb.rom");
    std::fs::write(&rom, &rom_bytes).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code, val) = run_json(&[rom_s, "--uefi-gpio", "--platform", "amd-sb800", "--json"], &root);
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-gpio/v1");
    assert_eq!(val["platform"], "amd-sb800");
    let apcb = val["apcb_blocks"].as_array().unwrap();
    assert!(!apcb.is_empty(), "{val}");
    let tokn = apcb
        .iter()
        .find(|b| b["tag"] == "TOKN")
        .expect("TOKN block reported");
    assert_eq!(tokn["version"], "v3");
    assert_eq!(tokn["group_id"], "0x3000");
    let entries = tokn["tokn_entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{tokn}");
    assert_eq!(entries[0]["token_type"], 0);
    assert_eq!(entries[0]["size"], 16);
    assert_eq!(entries[0]["flags"], 0);
    assert_eq!(entries[0]["payload_preview"], "020108100400ffff");
    assert_eq!(entries[1]["token_type"], 1);
    assert_eq!(entries[1]["size"], 24);
    assert_eq!(entries[1]["flags"], 1);
    assert!(entries[1]["payload_preview"]
        .as_str()
        .unwrap()
        .starts_with("020108040400ffff"));

    // `auto` must select amd-sb800 from the APCB signature even though the
    // synthetic image contains no 0xFED8xxxx immediates.
    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "amd-sb800");
    assert!(!auto_val["apcb_blocks"].as_array().unwrap().is_empty());

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_amd_indexed_banked_gpio_base_is_recorded() {
    let root = scratch();
    // `mov ecx, 0xfed81500`? No — use indexed addressing:
    //   mov eax, 3               (b8 03 00 00 00)
    //   mov ecx, dword [rax*4 + 0xfed81500]? We need unknown index value.
    // Use `xor eax, eax` so rax is unknown/concrete 0? To exercise unknown
    // index, clobber rax first via `mov eax, [rsp]`? Simpler: use `mov rcx,
    // qword [rax*4 + 0xfed81500]` where rax is loaded from memory (unknown).
    //   mov rax, [rsp]            (48 8b 04 24)
    //   mov rcx, [rax*4+0xfed81500] (48 8b 0c 85 00 15 d8 fe)
    //   ret (c3)
    let mut code = Vec::new();
    code.extend_from_slice(&[0x48, 0x8B, 0x04, 0x24]);
    code.extend_from_slice(&[0x48, 0x8B, 0x0C, 0x85, 0x00, 0x15, 0xD8, 0xFE]);
    code.push(0xC3);

    let image = build_fv_with_te_code([0x99; 16], &code);
    let rom = root.join("amd_indexed.rom");
    std::fs::write(&rom, &image).unwrap();
    let (code_exit, val) = run_json(
        &[rom.to_str().unwrap(), "--uefi-gpio", "--platform", "amd-sb800", "--json"],
        &root,
    );
    assert_eq!(code_exit, 0, "{val}");
    assert!(val["blocks"].as_object().unwrap().contains_key("gpio0"), "{val}");
    let banked = val["banked_gpio_pins"].as_array().unwrap();
    // offset 0 of gpio0 -> pin base + 0/4 = pin 0
    assert!(banked.iter().any(|p| p["pin"] == 0), "{banked:?}");

    std::fs::remove_dir_all(root).unwrap();
}

// ---------------------------------------------------------------------------
// Regression tests: false-positive AMD detection / status on Intel ROMs
// ---------------------------------------------------------------------------

fn build_apcb_v2_with_dfg_tag() -> Vec<u8> {
    // Minimal APCB v2 container (ver 0x20, hdr 0x20) with a `DFG ` sub-block
    // carrying a space in its 4-byte tag. Real B550/AMD APCB v2 blobs use
    // `DFG ` alongside CCXG/MEMG/GNBG/FCHG/CBSG; the parser must not stop at
    // the space.
    let dfg_size = 16 + 8;
    let mut dfg = Vec::new();
    dfg.extend_from_slice(b"DFG ");
    dfg.extend_from_slice(&0x0000u16.to_le_bytes()); // group_id
    dfg.extend_from_slice(&0x0010u16.to_le_bytes()); // header_size
    dfg.extend_from_slice(&0u32.to_le_bytes()); // flags
    dfg.extend_from_slice(&(dfg_size as u32).to_le_bytes());
    dfg.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22]);

    let total = 0x20 + dfg.len();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(b"APCB");
    out[4..6].copy_from_slice(&0x20u16.to_le_bytes()); // v2
    out[6..8].copy_from_slice(&0x20u16.to_le_bytes()); // hdr size
    out[8..12].copy_from_slice(&(total as u32).to_le_bytes());
    out[0x20..].copy_from_slice(&dfg);
    out
}

#[test]
fn uefi_gpio_apcb_v2_dfg_space_tag_is_parsed() {
    let root = scratch();
    let mut rom_bytes = build_apcb_v2_with_dfg_tag();
    // Add a module with an ordinary name. APCB v2 detection alone must
    // select amd-sb800 in `auto`.
    let te_sec = build_section(0x12, &build_te_x64_ret());
    let peim = build_ffs([0x55; 16], 0x06, &te_sec);
    let fv = build_fv(&[peim]);
    rom_bytes.extend_from_slice(&fv);

    let rom = root.join("amd_apcb_v2.rom");
    std::fs::write(&rom, &rom_bytes).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "amd-sb800", "--json"],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    let apcb = val["apcb_blocks"].as_array().unwrap();
    let dfg = apcb
        .iter()
        .find(|b| b["tag"] == "DFG ")
        .expect("DFG block with trailing space must be parsed");
    assert_eq!(dfg["version"], "v2");
    assert_eq!(dfg["size"], 24);

    let (code, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(code, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "amd-sb800", "{auto_val}");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_gpio_intel_nvram_module_and_espi_mmio_do_not_look_like_amd() {
    let root = scratch();
    // 1. An Intel module named `NvramDxe` contains the substring "amd"
    //    ("Nvr-amd-xe") and must not trigger AMD auto-detection. Build a TE
    //    module whose UI section sets the name to `NvramDxe`, with code that
    //    only performs a plain Intel eSPI write to 0xFED85428 (inside the
    //    generic 0xFED8xxxx window but not an AMD GPIO block).
    //
    //   mov dword ptr [0xfed85428], 0   -> c7 04 25 28 54 d8 fe 00 00 00 00
    //   xor eax, eax                    -> 31 c0
    //   ret                             -> c3
    let mut code = Vec::new();
    code.extend_from_slice(&[0xC7, 0x04, 0x25, 0x28, 0x54, 0xD8, 0xFE, 0, 0, 0, 0]);
    code.extend_from_slice(&[0x31, 0xC0]);
    code.push(0xC3);

    let te = build_te_with_code(&code);
    let te_sec = build_section(0x12, &te);
    let ui_payload: Vec<u8> = "NvramDxe"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .chain(std::iter::once(0))
        .chain(std::iter::once(0))
        .collect();
    let ui_sec = build_section(0x15, &ui_payload);
    let mut mod_body = ui_sec;
    mod_body.extend_from_slice(&te_sec);
    // FFS type 0x07 (DXE driver) so the executable module carries the name.
    let drv = build_ffs([0x44; 16], 0x07, &mod_body);
    let image = build_fv(&[drv]);
    let rom = root.join("intel_nvram_espi.rom");
    std::fs::write(&rom, &image).unwrap();
    let rom_s = rom.to_str().unwrap();

    // Verify the module name is indeed NvramDxe and uefi-inspect sees it.
    let (_, inspect) = run_json(&[rom_s, "--uefi-inspect", "--json"], &root);
    assert_eq!(inspect["modules"][0]["name"], "NvramDxe", "{inspect}");

    // Explicit AMD scan: MMIO at 0xFED85428 is an undocumented block (0x54),
    // so there is no concrete AMD GPIO/IOMUX/APCB evidence -> partial.
    let (code_exit, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "amd-sb800", "--json"],
        &root,
    );
    assert_eq!(code_exit, 2, "{val}");
    assert_eq!(val["status"], "partial", "{val}");
    assert!(val["banked_gpio_pins"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["gpio_pins"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["iomux_pins"].as_array().unwrap().is_empty(), "{val}");

    // `auto` must NOT route to amd-sb800 because of the "NvramDxe" name.
    // Add an Alder Lake FSP pad chain alongside the NvramDxe module; with
    // the fixed name check `auto` must pick the Intel profile (whereas the
    // old substring check matched "Nvr-amd-xe" and forced amd-sb800).
    let mut rom2_bytes = image.clone();
    for pin in 0..8u32 {
        let pad = (0x08 << 24) | (0x00 << 16) | pin;
        rom2_bytes.extend_from_slice(&pad.to_le_bytes());
        rom2_bytes.extend_from_slice(&(1u32 | (1 << 24)).to_le_bytes());
        rom2_bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    rom2_bytes.extend_from_slice(&[0xFFu8; 64]);
    let rom2 = root.join("intel_nvram_adl.rom");
    std::fs::write(&rom2, &rom2_bytes).unwrap();
    let (_, auto_val) = run_json(&[rom2.to_str().unwrap(), "--uefi-gpio", "--json"], &root);
    assert_ne!(auto_val["platform"], "amd-sb800", "{auto_val}");
    assert_eq!(auto_val["platform"], "alderlake-fsp", "{auto_val}");

    std::fs::remove_dir_all(root).unwrap();
}


#[test]
fn uefi_gpio_intel_pch_extracts_literals_and_auto_detection() {
    let root = scratch();
    // x86-64 code with PCH SB GPIO MMIO base and legacy PCI config ports:
    //   mov eax, 0xf80a0000  -> b8 00 00 0a f8
    //   mov eax, 0xcf8       -> b8 f8 0c 00 00
    //   mov eax, 0xcfc       -> b8 fc 0c 00 00
    //   xor eax, eax; ret
    let mut code = Vec::new();
    code.extend_from_slice(&[0xB8, 0x00, 0x00, 0x0A, 0xF8]);
    code.extend_from_slice(&[0xB8, 0xF8, 0x0C, 0x00, 0x00]);
    code.extend_from_slice(&[0xB8, 0xFC, 0x0C, 0x00, 0x00]);
    code.extend_from_slice(&[0x31, 0xC0, 0xC3]);

    let te = build_te_with_code(&code);
    let te_sec = build_section(0x12, &te);
    let ui_payload: Vec<u8> = "PchInitPeim"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .chain(std::iter::once(0))
        .chain(std::iter::once(0))
        .collect();
    let ui_sec = build_section(0x15, &ui_payload);
    let mut mod_body = ui_sec;
    mod_body.extend_from_slice(&te_sec);
    let peim = build_ffs([0x44; 16], 0x06, &mod_body);
    let image = build_fv(&[peim]);
    let rom = root.join("intel_pch.rom");
    std::fs::write(&rom, &image).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (_, inspect) = run_json(&[rom_s, "--uefi-inspect", "--json"], &root);
    assert_eq!(inspect["modules"][0]["name"], "PchInitPeim", "{inspect}");

    let (code_exit, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "intel-pch", "--json"],
        &root,
    );
    assert_eq!(code_exit, 2, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-gpio/v1");
    assert_eq!(val["platform"], "intel-pch");
    assert_eq!(val["status"], "partial");
    assert!(val["pch_modules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "PchInitPeim"), "{val}");
    assert!(val["mmio_addresses"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "0xf80a0000"), "{val}");
    assert!(val["pci_config_ports"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "0xcf8"), "{val}");
    assert!(val["pci_config_ports"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "0xcfc"), "{val}");
    assert!(val["gpio_tables"].as_array().unwrap().is_empty(), "{val}");
    assert!(val["limitations"].as_array().unwrap().iter().any(|l| {
        l.as_str()
            .unwrap_or("")
            .contains("do not embed Coreboot")
    }), "{val}");

    // `auto` must select intel-pch for a legacy PCH image instead of falling
    // back to amd-sb800.
    let (auto_exit, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(auto_exit, 2, "{auto_val}");
    assert_eq!(auto_val["platform"], "intel-pch", "{auto_val}");

    std::fs::remove_dir_all(root).unwrap();
}


#[test]
fn uefi_gpio_non_uefi_award_rom_cannot_report_amd_ok() {
    let root = scratch();
    // Non-UEFI blob with a fabricated run of distinct 3-byte entries that
    // resemble the heuristic AGESA GPIO_CONTROL shape (pin 160.., func 0/1,
    // cfg byte nonzero). Since there are no UEFI PE/TE modules, `amd-sb800`
    // must never report `ok`.
    let mut blob = vec![0xFFu8; 2048];
    let mut off = 512usize;
    for i in 0..8u8 {
        blob[off] = 160 + i;
        blob[off + 1] = i & 1;
        blob[off + 2] = 0x0B + i;
        off += 3;
    }
    blob[off] = 0xFF;
    let rom = root.join("award_like.bin");
    std::fs::write(&rom, &blob).unwrap();
    let (code_exit, val) = run_json(
        &[rom.to_str().unwrap(), "--uefi-gpio", "--platform", "amd-sb800", "--json"],
        &root,
    );
    assert_eq!(code_exit, 2, "{val}");
    assert_eq!(val["status"], "partial", "{val}");
    assert_eq!(val["modules_scanned"], 0, "{val}");
    std::fs::remove_dir_all(root).unwrap();
}


#[test]
fn uefi_gpio_intel_pch_extracts_vendor_stock_sparse_and_full_tables() {
    let root = scratch();
    // Synthetic PE32 with executable `.text` carrying PCH hints and a `.data`
    // section holding both SBPEI-style sparse override entries and a full
    // 96-entry LP-mode table (pins 0..95, cfg 0x44).
    let mut code = Vec::new();
    code.extend_from_slice(&[0xB8, 0x00, 0x00, 0x0A, 0xF8]); // mov eax, 0xf80a0000
    code.extend_from_slice(&[0xB8, 0xF8, 0x0C, 0x00, 0x00]); // mov eax, 0xcf8
    code.extend_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax,eax; ret
    let mut data = Vec::new();
    for (pin, cfg) in [(0u16, 0x0u16), (1, 0x0), (2, 0x3), (8, 0x20), (13, 0xb), (29, 0x5), (45, 0x3), (48, 0x0), (73, 0x3)] {
        data.extend_from_slice(&pin.to_le_bytes());
        data.extend_from_slice(&cfg.to_le_bytes());
    }
    data.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    for pin in 0..96u16 {
        // Realistic LP-mode cfg mix (not a single repeated constant).
        let cfg: u16 = match pin {
            8 => 0x00C3,
            13 => 0x0145,
            50 => 0x0443,
            _ => 0x0044,
        };
        data.extend_from_slice(&pin.to_le_bytes());
        data.extend_from_slice(&cfg.to_le_bytes());
    }

    let pe = build_pe32_with_text_and_data(&code, &data);
    let rom = root.join("stock_tables.efi");
    std::fs::write(&rom, &pe).unwrap();
    let rom_s = rom.to_str().unwrap();

    let (code_exit, val) = run_json(
        &[rom_s, "--uefi-gpio", "--platform", "intel-pch", "--json"],
        &root,
    );
    assert_eq!(code_exit, 0, "{val}");
    assert_eq!(val["status"], "ok", "{val}");
    let tables = val["gpio_tables"].as_array().unwrap();
    let sparse = tables
        .iter()
        .find(|t| t["table_kind"] == "sparse_override")
        .expect("sparse table");
    assert_eq!(sparse["section"], ".data");
    assert_eq!(sparse["section_offset"], 0);
    assert_eq!(sparse["entry_count"], 9);
    let masks = &sparse["override_masks"];
    // pins: 2(cfg3), 8(cfg0x20), 13(cfg0xb: use_sel+io_sel+invert), 29(cfg5), 45(cfg3), 73(cfg3)
    assert_eq!(masks["use_sel"][0], "0x20002004"); // pins 2,13,29
    assert_eq!(masks["io_sel"][0], "0x00002004"); // pins 2,13
    assert_eq!(masks["level"][0], "0x20000000"); // pin 29
    assert_eq!(masks["invert"], "0x00002000"); // pin 13
    assert_eq!(masks["blink"], "0x00000000");
    assert_eq!(masks["reset_rsmrst"][0], "0x00000100"); // pin 8
    assert_eq!(masks["use_sel"][1], "0x00002000"); // pin 45 (set2)
    assert_eq!(masks["io_sel"][1], "0x00002000"); // pin 45 (set2)
    assert_eq!(masks["use_sel"][2], "0x00000200"); // pin 73 (set3)
    assert_eq!(masks["io_sel"][2], "0x00000200"); // pin 73 (set3)

    let full = tables
        .iter()
        .find(|t| t["table_kind"] == "full_96")
        .expect("full_96 table");
    assert_eq!(full["section"], ".data");
    assert_eq!(full["section_offset"], 40);
    assert_eq!(full["entry_count"], 96);
    assert!(full["override_masks"].is_null(), "{full}");
    assert_eq!(full["entries"][0]["pin"], 0);
    assert_eq!(full["entries"][0]["config"], "0x0044");
    assert_eq!(full["entries"][95]["pin"], 95);

    // `auto` must pick intel-pch from the stock tables/hints.
    let (auto_exit, auto_val) = run_json(&[rom_s, "--uefi-gpio", "--json"], &root);
    assert_eq!(auto_exit, 0, "{auto_val}");
    assert_eq!(auto_val["platform"], "intel-pch", "{auto_val}");

    std::fs::remove_dir_all(root).unwrap();
}


#[test]
fn uefi_autoport_cli_end_to_end_with_coreboot_gpio_and_board() {
    let root = scratch();
    // Reuse the exact synthetic stock-table image shape (sparse legacy overrides
    // + full_96 LP table) plus an SBPEI module name so the coreboot audit links
    // vendor stock state against a real coreboot gpio.c / board directory.
    let mut code = Vec::new();
    code.extend_from_slice(&[0xB8, 0x00, 0x00, 0x0A, 0xF8]); // mov eax, 0xf80a0000
    code.extend_from_slice(&[0xB8, 0xF8, 0x0C, 0x00, 0x00]); // mov eax, 0xcf8
    code.extend_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax,eax; ret
    let mut data = Vec::new();
    for (pin, cfg) in [(0u16, 0x0u16), (1, 0x0), (2, 0x3), (8, 0x20), (13, 0xb), (29, 0x5), (45, 0x3), (48, 0x0), (73, 0x3)] {
        data.extend_from_slice(&pin.to_le_bytes());
        data.extend_from_slice(&cfg.to_le_bytes());
    }
    data.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    for pin in 0..96u16 {
        let cfg: u16 = match pin {
            8 => 0x00C3,
            13 => 0x0145,
            50 => 0x0443,
            _ => 0x0044,
        };
        data.extend_from_slice(&pin.to_le_bytes());
        data.extend_from_slice(&cfg.to_le_bytes());
    }
    let pe = build_pe32_with_text_and_data(&code, &data);
    let rom = root.join("autoport_stock.efi");
    std::fs::write(&rom, &pe).unwrap();

    // Minimal coreboot legacy gpio.c: pin 0 GPIO input LOW (matches vendor cfg 0x0),
    // pin 1 GPIO output LOW (vendor cfg 0x0 => mismatch: vendor NATIVE vs coreboot GPIO).
    let gpio = root.join("gpio.c");
    std::fs::write(
        &gpio,
        r#"
static const struct pch_gpio_set1 pch_gpio_set1_mode = {
    .gpio0 = GPIO_MODE_GPIO,
    .gpio1 = GPIO_MODE_GPIO,
};
static const struct pch_gpio_set1 pch_gpio_set1_direction = {
    .gpio0 = GPIO_DIR_INPUT,
    .gpio1 = GPIO_DIR_OUTPUT,
};
"#,
    )
    .unwrap();

    // Minimal coreboot board directory with Kconfig, devicetree.cb, board_info.txt,
    // hda_verb.c and a fake data.vbt header.
    let board = root.join("board");
    std::fs::create_dir_all(&board).unwrap();
    std::fs::write(
        board.join("Kconfig"),
        "config MAINBOARD_DIR\n\tdefault \"asrock/b85m_pro4\"\nconfig MAINBOARD_PART_NUMBER\n\tdefault \"B85M Pro4\"\n\tselect SOUTHBRIDGE_INTEL_LYNXPOINT\n",
    )
    .unwrap();
    std::fs::write(
        board.join("board_info.txt"),
        "Category: desktop\nROM protocol: SPI\n",
    )
    .unwrap();
    std::fs::write(
        board.join("devicetree.cb"),
        "chip northbridge/intel/haswell\ndevice pci 00.0 on end\ndevice pci 16.1 off end\nchip southbridge/intel/lynxpoint\n",
    )
    .unwrap();
    std::fs::write(
        board.join("hda_verb.c"),
        "const u32 cim_verb_data[] = {\n0x10ec0892,\nAZALIA_SUBVENDOR(0, 0x1849c892),\nAZALIA_PIN_CFG(0, 0x14, 0x01014020),\nAZALIA_RESET(0),\n};\n",
    )
    .unwrap();
    std::fs::write(board.join("data.vbt"), b"$VBT HASWELL    \0rest").unwrap();

    let rom_s = rom.to_str().unwrap();
    let gpio_s = gpio.to_str().unwrap();
    let board_s = board.to_str().unwrap();

    // JSON, with both coreboot gpio.c and board directory.
    let (code_exit, val) = run_json(
        &[
            rom_s,
            "--uefi-autoport",
            "--platform",
            "intel-pch",
            "--coreboot-gpio",
            gpio_s,
            "--coreboot-board",
            board_s,
            "--json",
        ],
        &root,
    );
    assert_eq!(code_exit, 0, "{val}");
    assert_eq!(val["schema"], "rsleigh.uefi-autoport/v1", "{val}");
    assert_eq!(val["platform"], "intel-pch", "{val}");
    assert_eq!(val["tables_scanned"], 2, "{val}");
    assert!(val["reconstructed_pins"].as_array().unwrap().len() >= 105);
    assert!(
        val["register_trace"].as_array().unwrap().iter().any(|row| row[0] == "GP_LVL1 @0x0c"),
        "{val}"
    );
    let audit = &val["coreboot_audit"];
    // C99 designated initializers zero-initialize omitted legacy bitfields, so
    // all 9 explicit vendor sparse entries are compared against coreboot
    // implicit defaults (NATIVE/OUT/LOW/PWROK).
    assert_eq!(audit["compared_pins"], 9, "{audit}");
    assert!(audit["proved_mismatches"].as_u64().unwrap() >= 2, "{audit}");
    let findings = audit["findings"].as_array().unwrap();
    let f0 = findings
        .iter()
        .find(|f| f["pin"] == 0 && f["field"] == "mode")
        .expect("pin0 mode mismatch");
    assert_eq!(f0["confidence"], "proved", "{f0}");
    assert_eq!(f0["vendor_value"], "NATIVE", "{f0}");
    assert_eq!(f0["coreboot_value"], "GPIO", "{f0}");
    let f1 = findings
        .iter()
        .find(|f| f["pin"] == 1 && f["field"] == "mode")
        .expect("pin1 mode mismatch");
    assert_eq!(f1["confidence"], "proved", "{f1}");
    assert_eq!(f1["vendor_value"], "NATIVE", "{f1}");
    assert_eq!(f1["coreboot_value"], "GPIO", "{f1}");
    let board_out = &val["coreboot_board"];
    assert_eq!(board_out["mainboard_dir"], "asrock/b85m_pro4", "{board_out}");
    assert_eq!(board_out["kconfig_part_number"], "B85M Pro4", "{board_out}");
    assert_eq!(board_out["board_info"]["ROM protocol"], "SPI", "{board_out}");
    assert_eq!(board_out["devicetree_devices_on"][0], "00.0", "{board_out}");
    assert_eq!(board_out["devicetree_devices_off"][0], "16.1", "{board_out}");
    assert_eq!(board_out["hda_verb_codec_ids"][0], "0x10ec0892", "{board_out}");
    assert_eq!(board_out["hda_resets"].as_array().unwrap().len(), 1, "{board_out}");
    assert_eq!(board_out["data_vbt_signature"], "$VBT HASWELL", "{board_out}");

    // Without --coreboot-board, the field is null and a limitation notes it.
    let (code2, val2) = run_json(
        &[rom_s, "--uefi-autoport", "--platform", "intel-pch", "--json"],
        &root,
    );
    assert_eq!(code2, 0, "{val2}");
    assert!(val2["coreboot_board"].is_null(), "{val2}");
    assert!(val2["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("--coreboot-board")));
    assert!(val2["coreboot_audit"].is_null(), "{val2}");

    // Missing --coreboot-board path is a stable input_unreadable error (exit 1, JSON on stderr/stdout).
    let out = Command::new(RSLEIGH_BIN)
        .args([
            rom_s,
            "--uefi-autoport",
            "--platform",
            "intel-pch",
            "--coreboot-board",
            root.join("does-not-exist").to_str().unwrap(),
            "--json",
        ])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err_val: Value = serde_json::from_slice(&out.stderr)
        .or_else(|_| serde_json::from_slice(&out.stdout))
        .unwrap_or(Value::Null);
    assert_eq!(err_val["error_code"], "input_unreadable", "{err_val}");
    assert_eq!(err_val["status"], "failed", "{err_val}");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn uefi_autoport_cli_fsp_and_amd_with_coreboot_macros() {
    let root = scratch();
    // 1. Intel FSP synthetic image + Intel PAD_CFG_* coreboot gpio.c.
    let fsp = root.join("fsp.rom");
    std::fs::write(&fsp, build_fsp_gpio_image()).unwrap();
    let fsp_gpio = root.join("fsp_gpio.c");
    std::fs::write(
        &fsp_gpio,
        r#"
static const struct pad_config gpio_table[] = {
    PAD_CFG_NF(GPP_A0, NONE, PLTRST, NF1),
    PAD_CFG_GPI(GPP_B15, NONE, PLTRST),
    PAD_CFG_NF(GPP_C2, NONE, PLTRST, NF1),
    PAD_CFG_GPI_SCI(GPP_F1, NONE, DEEP, EDGE_SINGLE, INVERT),
    PAD_CFG_GPI_SCI(GPP_G7, UP_20K, PLTRST, EDGE_SINGLE, INVERT),
    PAD_CFG_TERM_GPO(GPD12, 1, DN_5K, RSMRST),
};
"#,
    )
    .unwrap();
    let (code, val) = run_json(
        &[
            fsp.to_str().unwrap(),
            "--uefi-autoport",
            "--platform",
            "alderlake-fsp",
            "--coreboot-gpio",
            fsp_gpio.to_str().unwrap(),
            "--json",
        ],
        &root,
    );
    assert_eq!(code, 0, "{val}");
    assert_eq!(val["platform"], "alderlake-fsp", "{val}");
    assert!(val["coreboot_header"].as_str().unwrap_or("").contains("PAD_CFG_"), "{val}");
    assert!(val["coreboot_audit"]["compared_pins"].as_u64().unwrap() >= 6, "{val}");
    assert_eq!(val["coreboot_audit"]["proved_mismatches"], 0, "{val}");
    assert_eq!(val["firmware_params"]["vbt_count"], 0, "{val}");

    // 2. AMD synthetic image (banked GPIO helper access) + AMD soc_amd_gpio coreboot gpio.c.
    let mut amd_code = Vec::new();
    amd_helper_mmio_call(0xfed8_1514, 3, 0x00D0_0000, &mut amd_code); // pin 5: UP + OUT HIGH
    amd_helper_mmio_call(0xfed8_171c, 4, 0x0000_0000, &mut amd_code); // pin 135
    amd_code.push(0xC3);
    let amd_image = build_fv_with_te_code([0x55; 16], &amd_code);
    let amd_rom = root.join("amd.rom");
    std::fs::write(&amd_rom, &amd_image).unwrap();
    let amd_gpio = root.join("amd_gpio.c");
    std::fs::write(
        &amd_gpio,
        r#"
static const struct soc_amd_gpio gpio_table[] = {
    PAD_GPO(GPIO_5, HIGH),
    PAD_NF(GPIO_135, PCIE_RST_L, PULL_NONE),
};
"#,
    )
    .unwrap();
    let (acode, aval) = run_json(
        &[
            amd_rom.to_str().unwrap(),
            "--uefi-autoport",
            "--platform",
            "amd-sb800",
            "--coreboot-gpio",
            amd_gpio.to_str().unwrap(),
            "--json",
        ],
        &root,
    );
    assert_eq!(acode, 0, "{aval}");
    assert_eq!(aval["platform"], "amd-sb800", "{aval}");
    assert!(!aval["register_trace"].as_array().unwrap().is_empty(), "{aval}");
    let apins = aval["reconstructed_pins"].as_array().unwrap();
    let p5 = apins
        .iter()
        .find(|p| p["pin"] == 5)
        .expect("pin 5 reconstructed");
    assert_eq!(p5["pull"]["value"], "UP", "{p5}");
    assert_eq!(p5["direction"]["value"], "OUT", "{p5}");
    assert_eq!(p5["level"]["value"], "HIGH", "{p5}");
    let aaudit = &aval["coreboot_audit"];
    assert!(aaudit["compared_pins"].as_u64().unwrap() >= 2, "{aaudit}");
    assert!(aaudit["expected_absent"].is_null(), "{aaudit}");

    std::fs::remove_dir_all(root).unwrap();
}

fn build_pe32_with_text_and_data(code: &[u8], data: &[u8]) -> Vec<u8> {
    // Minimal PE32 (i386) with 2 sections: `.text` and `.data`.
    let pe_off = 0x80usize;
    let opt_size = 0xE0usize;
    let sec_table = pe_off + 24 + opt_size;
    let raw_text = 0x200usize;
    let raw_data = raw_text + align_up(code.len(), 0x200);
    let size_image = raw_data + align_up(data.len(), 0x200);
    let mut out = vec![0u8; size_image];
    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    out[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    out[pe_off + 4..pe_off + 6].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
    out[pe_off + 6..pe_off + 8].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    out[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = pe_off + 24;
    out[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
    out[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // image_base
    out[opt + 56..opt + 60].copy_from_slice(&(size_image as u32).to_le_bytes()); // SizeOfImage
    out[opt + 60..opt + 64].copy_from_slice(&(raw_text as u32).to_le_bytes()); // SizeOfHeaders
    out[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI_APPLICATION subsystem
    let sections: [(&[u8], usize, usize, u32, u32); 2] = [
        (b".text", raw_text, code.len(), 0x6000_0020, 0x1000),
        (b".data", raw_data, data.len(), 0xC000_0040, 0x3000),
    ];
    for (idx, &(name, raw_ptr, raw_size, chars, va)) in sections.iter().enumerate() {
        let o = sec_table + idx * 40;
        out[o..o + name.len()].copy_from_slice(name);
        out[o + 8..o + 12].copy_from_slice(&(raw_size as u32).to_le_bytes());
        out[o + 12..o + 16].copy_from_slice(&va.to_le_bytes());
        out[o + 16..o + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        out[o + 20..o + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        out[o + 36..o + 40].copy_from_slice(&chars.to_le_bytes());
    }
    out[raw_text..raw_text + code.len()].copy_from_slice(code);
    out[raw_data..raw_data + data.len()].copy_from_slice(data);
    out
}

#[test]
fn coreboot_inspect_cli_reports_fmap_and_partial_on_raw() {
    let root = scratch();
    // FMAP with two areas and no CBFS: status must be partial because the CBFS
    // limitation is still present, while the FMAP area list is fully decoded.
    let mut fmap = Vec::new();
    fmap.extend_from_slice(b"__FMAP__");
    fmap.push(1);
    fmap.push(1);
    fmap.extend_from_slice(&0u64.to_le_bytes());
    fmap.extend_from_slice(&0x1000u32.to_le_bytes());
    let mut name = [0u8; 32];
    name[..4].copy_from_slice(b"TEST");
    fmap.extend_from_slice(&name);
    fmap.extend_from_slice(&2u16.to_le_bytes());
    for (off, size, area_name, flags) in [
        (0u32, 0x100u32, "BOOTBLOCK", 1u16),
        (0x100, 0x800, "COREBOOT", 5),
    ] {
        fmap.extend_from_slice(&off.to_le_bytes());
        fmap.extend_from_slice(&size.to_le_bytes());
        let mut an = [0u8; 32];
        an[..area_name.len()].copy_from_slice(area_name.as_bytes());
        fmap.extend_from_slice(&an);
        fmap.extend_from_slice(&flags.to_le_bytes());
    }
    let mut image = vec![0u8; 0x100];
    image.extend_from_slice(&fmap);
    let rom = root.join("coreboot.rom");
    std::fs::write(&rom, &image).unwrap();
    let (code, val) = run_json(
        &[rom.to_str().unwrap(), "--coreboot-inspect", "--json"],
        &root,
    );
    assert_eq!(code, 2, "{val}");
    assert_eq!(val["schema"], "rsleigh.coreboot-inspect/v1");
    assert_eq!(val["status"], "partial");
    assert_eq!(val["fmap"]["area_count"], 2, "{val}");
    assert_eq!(val["fmap"]["areas"][0]["name"], "BOOTBLOCK", "{val}");
    assert_eq!(val["fmap"]["areas"][1]["name"], "COREBOOT", "{val}");
    assert!(val["cbfs"].is_null(), "{val}");
    assert!(val["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap_or("").contains("CBFS")));

    // A raw non-FMAP image reports partial with both limitations.
    let raw = root.join("raw.bin");
    std::fs::write(&raw, b"not coreboot").unwrap();
    let (rcode, rval) = run_json(
        &[raw.to_str().unwrap(), "--coreboot-inspect", "--json"],
        &root,
    );
    assert_eq!(rcode, 2, "{rval}");
    assert!(rval["fmap"].is_null(), "{rval}");
    assert!(rval["cbfs"].is_null(), "{rval}");
    assert_eq!(rval["limitations"].as_array().unwrap().len(), 2, "{rval}");

    std::fs::remove_dir_all(root).unwrap();
}
