//! Container detection and the executability guard.
//!
//! The regression these tests protect against is specific: a Superpack archive is a
//! valid ELF header wrapped around a data blob with no executable segment, so function
//! discovery legitimately finds nothing. Before the guard, `--agent-brief` reported
//! `status: ok` with an empty function list, which reads as a successful analysis of a
//! code-free file. An agent has no way to tell that apart from "this binary has no
//! functions", so it stops investigating a target that actually contains the code it
//! was looking for.

use std::io::Write;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsleigh");
const SUPER_PACK_MAGIC: [u8; 4] = [0x00, 0x01, 0xc0, 0x50];

/// Minimal aarch64 ELF64 shared object with no executable segment: an ELF header,
/// a `.dynsym` holding the Superpack markers, and a data-only `PT_LOAD`.
fn data_only_elf_with_superpack_markers() -> Vec<u8> {
    // 64-byte ELF header + one 56-byte program header = 120 bytes of headers.
    let mut data = vec![0u8; 120];
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // ELFCLASS64
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1; // EV_CURRENT
    data[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    data[18..20].copy_from_slice(&0xB7u16.to_le_bytes()); // EM_AARCH64
    data[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    data[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    data[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    data[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD, flags = RW (0b110): readable and writable, deliberately NOT executable.
    let ph = 64;
    data[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    data[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes()); // p_flags = R|W
    data[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    data[ph + 16..ph + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
    data[ph + 32..ph + 40].copy_from_slice(&120u64.to_le_bytes()); // p_filesz

    // Archive body: Superpack magic, entry count, and the exported marker trio.
    // The archive header is 0x38 bytes measured from the magic itself, and it sits after the
    // ELF headers here, which is how the real container is laid out too.
    let mut body = vec![0u8; 0x38];
    body[0..4].copy_from_slice(&SUPER_PACK_MAGIC);
    body[12..16].copy_from_slice(&2u32.to_le_bytes()); // two packed members
    body.extend_from_slice(b"_superpack_archive_start\0");
    body.extend_from_slice(b"_superpack_archive_size\0");
    body.extend_from_slice(b"_superpack_archive_end\0");
    // Two directory entries so the name parser has something to report.
    for name in ["libwhatsappmerged.so", "libopus_mlow.so"] {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        if body.len() % 2 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&[0u8; 16]);
    }
    data.extend_from_slice(&body);
    data
}

/// A zip archive containing an Android-style native library and a dex.
fn zip_bundle() -> Vec<u8> {
    // Stored (uncompressed) entries, so the central directory is easy to write by hand.
    let entries: [(&str, &[u8]); 3] = [
        ("lib/arm64-v8a/libs.so", b"\x7fELFfake-native"),
        ("classes.dex", b"dex\n035\0fake"),
        ("resources.arsc", b"fake-arsc"),
    ];

    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, payload) in entries {
        let offset = out.len() as u32;
        let crc = crc32(payload);
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(payload);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // stored
        central.extend_from_slice(&0u16.to_le_bytes()); // time
        central.extend_from_slice(&0u16.to_le_bytes()); // date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn write_temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("rsleigh-containers-{}-{name}", std::process::id()));
    let mut file = std::fs::File::create(&path).expect("create temp file");
    file.write_all(bytes).expect("write temp file");
    path
}

fn run_brief(path: &std::path::Path) -> (String, i32) {
    let output = Command::new(BIN)
        .arg(path)
        .arg("--agent-brief")
        .output()
        .expect("run rsleigh");
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        output.status.code().unwrap_or(-1),
    )
}

#[test]
fn data_only_elf_is_not_reported_as_a_successful_analysis() {
    let path = write_temp("data-only.so", &data_only_elf_with_superpack_markers());
    let (stdout, code) = run_brief(&path);
    let _ = std::fs::remove_file(&path);

    // The regression: this used to be "status": "ok" with an empty function list.
    assert!(
        stdout.contains("\"status\": \"no_executable_code\""),
        "expected no_executable_code status, got: {stdout}"
    );
    assert!(
        !stdout.contains("\"status\": \"ok\""),
        "a data-only image must not report ok, got: {stdout}"
    );
    // A non-zero exit so shell pipelines notice too.
    assert_ne!(code, 0, "expected a non-zero exit code, got {code}");
}

#[test]
fn data_only_elf_reports_executable_code_false() {
    let path = write_temp("exec-flag.so", &data_only_elf_with_superpack_markers());
    let (stdout, _) = run_brief(&path);
    let _ = std::fs::remove_file(&path);

    assert!(
        stdout.contains("\"executable_code\": false"),
        "expected executable_code false, got: {stdout}"
    );
}

#[test]
fn superpack_container_is_identified_with_its_members() {
    let path = write_temp("superpack.so", &data_only_elf_with_superpack_markers());
    let (stdout, _) = run_brief(&path);
    let _ = std::fs::remove_file(&path);

    assert!(stdout.contains("\"kind\": \"superpack\""), "expected superpack kind, got: {stdout}");
    assert!(
        stdout.contains("libwhatsappmerged.so"),
        "expected the packed member names, got: {stdout}"
    );
    assert!(
        stdout.contains("libsuperpack.so"),
        "expected guidance pointing at libsuperpack.so, got: {stdout}"
    );
}

#[test]
fn zip_bundle_is_identified_with_analysable_members() {
    let path = write_temp("bundle.apk", &zip_bundle());
    let (stdout, _) = run_brief(&path);
    let _ = std::fs::remove_file(&path);

    assert!(stdout.contains("\"kind\": \"zip_bundle\""), "expected zip_bundle kind, got: {stdout}");
    assert!(
        stdout.contains("lib/arm64-v8a/libs.so"),
        "expected the native library member, got: {stdout}"
    );
    assert!(stdout.contains("classes.dex"), "expected the dex member, got: {stdout}");
    assert!(
        !stdout.contains("resources.arsc"),
        "non-code members should not be listed, got: {stdout}"
    );
}

#[test]
fn a_normal_binary_still_reports_ok() {
    // The guard must not fire on a real executable: use this test binary's own image.
    let self_path = std::env::current_exe().expect("current exe");
    let data = std::fs::read(&self_path).expect("read self");
    let path = write_temp("normal-elf", &data);
    let (stdout, _) = run_brief(&path);
    let _ = std::fs::remove_file(&path);

    assert!(
        stdout.contains("\"executable_code\": true"),
        "a real executable must report executable_code true, got: {stdout}"
    );
    assert!(
        !stdout.contains("\"status\": \"no_executable_code\""),
        "a real executable must not be flagged, got: {stdout}"
    );
    assert!(stdout.contains("\"kind\": \"none\""), "a real executable is not a container, got: {stdout}");
}
