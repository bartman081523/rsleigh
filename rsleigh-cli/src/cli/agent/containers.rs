//! Container formats that are not executable images but are routinely handed to a
//! disassembler: Android app bundles and Facebook's Superpack archives.
//!
//! Both cases matter because the generic ELF path cannot tell them apart from a
//! normal shared object. A Superpack archive, in particular, is a valid ELF header
//! wrapped around a data blob with no executable segment at all, so every function
//! discovery pass legitimately finds nothing. Reporting that as `status: ok` with
//! zero functions is a silent false negative: the caller cannot distinguish "this
//! binary has no functions" from "this file is not code, unpack it first".

use serde_json::{json, Value};

/// Superpack magic, little-endian `0x50c00100` at the start of the archive header.
pub const SUPER_PACK_MAGIC: [u8; 4] = [0x00, 0x01, 0xc0, 0x50];

/// Symbols a Superpack archive exports so the Android linker accepts it as a library.
const SUPER_PACK_MARKERS: [&str; 3] = [
    "_superpack_archive_start",
    "_superpack_archive_size",
    "_superpack_archive_end",
];

/// What a container sniff concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerKind {
    /// A zip archive, including APK/APKM/APKS/XAPK bundles.
    ZipBundle,
    /// A Facebook Superpack archive: ELF-shaped, data-only, with compressed members.
    SuperPack,
    /// Not a container we recognise.
    None,
}

/// A member discovered inside a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMember {
    /// Path inside the container, or the member name for a Superpack.
    pub name: String,
    /// Uncompressed size when known.
    pub size: Option<u64>,
    /// What the member is, so a caller knows whether it is worth unpacking.
    pub role: MemberRole,
}

/// Why a member is interesting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberRole {
    /// A native shared object, i.e. actual code.
    NativeLibrary,
    /// A Dalvik executable.
    Dex,
    /// An APK split, e.g. `split_config.arm64_v8a.apk`.
    ApkSplit,
    /// A Superpack member carrying a shared object.
    PackedLibrary,
    /// Anything else.
    Other,
}

impl MemberRole {
    fn as_str(self) -> &'static str {
        match self {
            MemberRole::NativeLibrary => "native_library",
            MemberRole::Dex => "dex",
            MemberRole::ApkSplit => "apk_split",
            MemberRole::PackedLibrary => "packed_library",
            MemberRole::Other => "other",
        }
    }
}

/// The result of sniffing a file for a container format.
#[derive(Debug, Clone)]
pub struct ContainerReport {
    pub kind: ContainerKind,
    pub members: Vec<ContainerMember>,
    /// Free-form facts worth surfacing, e.g. the Superpack entry count.
    pub notes: Vec<String>,
}

impl ContainerReport {
    fn empty(kind: ContainerKind) -> Self {
        Self { kind, members: Vec::new(), notes: Vec::new() }
    }

    /// Render as JSON for the agent contract.
    pub fn to_json(&self) -> Value {
        json!({
            "kind": match self.kind {
                ContainerKind::ZipBundle => "zip_bundle",
                ContainerKind::SuperPack => "superpack",
                ContainerKind::None => "none",
            },
            "members": self.members.iter().map(|m| json!({
                "name": m.name,
                "size": m.size,
                "role": m.role.as_str(),
            })).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }
}

/// Classify a member path.
fn role_for(name: &str) -> MemberRole {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("lib/") && lower.ends_with(".so") || lower.ends_with(".so") && lower.contains("/lib") {
        MemberRole::NativeLibrary
    } else if lower.ends_with(".dex") {
        MemberRole::Dex
    } else if lower.starts_with("split_config") && lower.ends_with(".apk")
        || lower.ends_with(".apk") && lower.contains("split")
    {
        MemberRole::ApkSplit
    } else if lower.ends_with(".so") {
        MemberRole::NativeLibrary
    } else {
        MemberRole::Other
    }
}

/// Sniff `data` for a known container.
///
/// `path` is only used for reporting, never to decide the format: an Android split
/// is routinely renamed, and the Superpack magic is more trustworthy than the name.
///
/// `has_executable_code` disambiguates the marker-only Superpack case; pass `None` when the
/// image could not be parsed at all.
pub fn sniff(path: &str, data: &[u8], has_executable_code: Option<bool>) -> ContainerReport {
    if let Some(report) = sniff_superpack(path, data, has_executable_code.unwrap_or(false)) {
        return report;
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return sniff_zip(path, data);
    }
    ContainerReport::empty(ContainerKind::None)
}

/// Detect a Superpack archive.
///
/// The `00 01 c0 50` magic is the primary signal. The `_superpack_archive_*` symbol trio is
/// only used as a secondary signal when the image also has no executable code: those names are
/// ordinary strings that any binary referencing the format would contain, so on their own they
/// produce false positives (this tool's own test binary contains them).
fn sniff_superpack(path: &str, data: &[u8], has_executable_code: bool) -> Option<ContainerReport> {
    let has_magic = data
        .windows(SUPER_PACK_MAGIC.len())
        .take(4096)
        .any(|w| w == SUPER_PACK_MAGIC);
    let has_markers = SUPER_PACK_MARKERS
        .iter()
        .all(|m| data.windows(m.len()).any(|w| w == m.as_bytes()));
    if !has_magic && !(has_markers && !has_executable_code) {
        return None;
    }

    let mut report = ContainerReport::empty(ContainerKind::SuperPack);
    report.notes.push(
        "Superpack archive: an ELF-shaped data container with no executable segment. \
         Its members are compressed; libsuperpack.so unpacks them at load time."
            .to_string(),
    );
    if let Some((count, names)) = parse_superpack_directory(data) {
        report
            .notes
            .push(format!("directory lists {count} packed member(s)"));
        for name in names {
            report.members.push(ContainerMember {
                size: None,
                role: if name.ends_with(".so") {
                    MemberRole::PackedLibrary
                } else {
                    MemberRole::Other
                },
                name,
            });
        }
    } else {
        report
            .notes
            .push("directory could not be parsed; the layout may have changed".to_string());
    }
    report.notes.push(format!(
        "unpack with libsuperpack.so before analysis; {path} itself contains no code"
    ));
    Some(report)
}

/// Parse the Superpack directory for member names.
///
/// The header carries the entry count as a little-endian `u32` at offset 12 of the
/// archive. The per-entry metadata layout is not stable enough to walk by arithmetic:
/// the observed archive pads entries inconsistently, and the size fields are not dense
/// offsets (they sum to far more than the file), so they cannot be used to locate data
/// either. What *is* reliable is the name table itself, so the names are scanned and
/// returned in order. Extraction needs `libsuperpack.so` regardless.
fn parse_superpack_directory(data: &[u8]) -> Option<(u32, Vec<String>)> {
    let start = data
        .windows(SUPER_PACK_MAGIC.len())
        .position(|w| w == SUPER_PACK_MAGIC)?;
    let count_at = start.checked_add(12)?;
    if count_at + 4 > data.len() {
        return None;
    }
    let count = u32::from_le_bytes(data[count_at..count_at + 4].try_into().ok()?);
    if count == 0 || count > 100_000 {
        return None;
    }

    // The directory follows the fixed header and is far smaller than the payload.
    const DIRECTORY_PROBE: usize = 0x8000;
    let region_start = start + 0x38;
    let region_end = (region_start + DIRECTORY_PROBE).min(data.len());
    if region_start >= region_end {
        return None;
    }
    let region = &data[region_start..region_end];

    let mut names: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < region.len() && (names.len() as u32) < count {
        // Every member of this archive is a shared object named `lib*.so`. Anchoring on the
        // `lib` prefix is what makes the scan robust: the byte immediately before a name is
        // the tail of the previous entry's metadata, so a naive run-based scan picks up
        // junk such as `Klibfbjni.so` or `rlibfbjni.so`.
        if !region[i..].starts_with(b"lib") {
            i += 1;
            continue;
        }
        let is_name_byte = |b: u8| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+' | b'/')
        };
        let begin = i;
        while i < region.len() && is_name_byte(region[i]) {
            i += 1;
        }
        let candidate = &region[begin..i];
        let terminated = region.get(i) == Some(&0);
        if terminated && candidate.ends_with(b".so") && candidate.len() > 4 {
            names.push(String::from_utf8_lossy(candidate).to_string());
        }
    }

    if names.is_empty() {
        return None;
    }
    Some((count, names))
}

/// Read the entries of a zip central directory.
///
/// Only names and sizes are needed, so this walks the end-of-central-directory record
/// and the central directory entries directly instead of pulling in a zip dependency.
fn zip_entries(data: &[u8]) -> Vec<(String, u64)> {
    const EOCD_SIG: u32 = 0x0605_4b50;
    const EOCD64_LOCATOR_SIG: u32 = 0x0706_4b50;
    const CENTRAL_SIG: u32 = 0x0201_4b50;

    let read_u32 = |at: usize| -> Option<u32> {
        data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let read_u64 = |at: usize| -> Option<u64> {
        data.get(at..at + 8).map(|b| {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        })
    };

    // The EOCD record sits at the end, after a variable-length comment, so scan backwards.
    let search_start = data.len().saturating_sub(66 * 1024);
    let mut eocd = None;
    for at in (search_start..data.len().saturating_sub(21)).rev() {
        if read_u32(at) == Some(EOCD_SIG) {
            eocd = Some(at);
            break;
        }
    }
    let Some(eocd) = eocd else { return Vec::new() };

    let mut count = data
        .get(eocd + 10..eocd + 12)
        .map(|b| u16::from_le_bytes([b[0], b[1]]) as u64)
        .unwrap_or(0);
    let mut dir_offset = read_u32(eocd + 16).unwrap_or(0) as u64;

    // ZIP64: the 32-bit fields are saturated and the real values live in the ZIP64 EOCD.
    if count == 0xFFFF || dir_offset == 0xFFFF_FFFF {
        let locator = (search_start..eocd)
            .rev()
            .find(|at| read_u32(*at) == Some(EOCD64_LOCATOR_SIG));
        if let Some(locator) = locator {
            if let Some(z64) = read_u64(locator + 8) {
                let z64 = z64 as usize;
                count = read_u64(z64 + 32).unwrap_or(count);
                dir_offset = read_u64(z64 + 48).unwrap_or(dir_offset);
            }
        }
    }

    let mut entries = Vec::new();
    let mut pos = dir_offset as usize;
    for _ in 0..count {
        if read_u32(pos) != Some(CENTRAL_SIG) {
            break;
        }
        let size = read_u32(pos + 24).unwrap_or(0) as u64;
        let name_len = data
            .get(pos + 28..pos + 30)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .unwrap_or(0);
        let extra_len = data
            .get(pos + 30..pos + 32)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .unwrap_or(0);
        let comment_len = data
            .get(pos + 32..pos + 34)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .unwrap_or(0);
        let name_at = pos + 46;
        let Some(name_bytes) = data.get(name_at..name_at + name_len) else { break };
        entries.push((String::from_utf8_lossy(name_bytes).to_string(), size));
        pos = name_at + name_len + extra_len + comment_len;
    }
    entries
}

/// List a zip-based Android bundle.
fn sniff_zip(path: &str, data: &[u8]) -> ContainerReport {
    let mut report = ContainerReport::empty(ContainerKind::ZipBundle);
    let mut members = Vec::new();
    for (name, size) in zip_entries(data) {
        let role = role_for(&name);
        if role == MemberRole::Other {
            continue;
        }
        members.push(ContainerMember {
            name,
            size: Some(size),
            role,
        });
    }
    if members.is_empty() {
        report
            .notes
            .push("zip archive with no native libraries, dex files or APK splits".to_string());
        return report;
    }
    report
        .notes
        .push("Android bundle: unpack the native library for the target ABI, then analyse that".to_string());
    report.notes.push(format!(
        "{} analysable member(s) in {path}",
        members.len()
    ));
    members.sort_by(|a, b| a.name.cmp(&b.name));
    report.members = members;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal Superpack-shaped blob: magic, entry count, then names.
    fn synthetic_superpack(names: &[&str]) -> Vec<u8> {
        let mut data = vec![0u8; 0x38];
        data[0..4].copy_from_slice(&SUPER_PACK_MAGIC);
        data[12..16].copy_from_slice(&(names.len() as u32).to_le_bytes());
        for name in names {
            data.extend_from_slice(name.as_bytes());
            data.push(0);
            if (data.len() - 0x38) % 2 != 0 {
                data.push(0);
            }
            // size + hash
            data.extend_from_slice(&[0u8; 16]);
        }
        data
    }

    #[test]
    fn detects_superpack_by_magic() {
        let data = synthetic_superpack(&["liba.so", "libb.so"]);
        let report = sniff("libs.so", &data, None);
        assert_eq!(report.kind, ContainerKind::SuperPack);
        assert_eq!(
            report.members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            vec!["liba.so", "libb.so"]
        );
        assert!(report.members.iter().all(|m| m.role == MemberRole::PackedLibrary));
    }

    #[test]
    fn detects_superpack_by_symbol_trio_without_magic() {
        let mut data = vec![0u8; 64];
        data.extend_from_slice(b"_superpack_archive_start\0_superpack_archive_size\0_superpack_archive_end\0");
        let report = sniff("libs.so", &data, None);
        assert_eq!(report.kind, ContainerKind::SuperPack);
    }

    #[test]
    fn plain_elf_is_not_a_container() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(b"\x7fELF");
        let report = sniff("libsuperpack.so", &data, None);
        assert_eq!(report.kind, ContainerKind::None);
    }

    #[test]
    fn classifies_apk_members_by_role() {
        assert_eq!(role_for("lib/arm64-v8a/libs.so"), MemberRole::NativeLibrary);
        assert_eq!(role_for("classes.dex"), MemberRole::Dex);
        assert_eq!(role_for("split_config.arm64_v8a.apk"), MemberRole::ApkSplit);
        assert_eq!(role_for("resources.arsc"), MemberRole::Other);
    }

    #[test]
    fn superpack_report_has_no_code_members_of_its_own() {
        // The members are packed, so nothing inside is directly analysable.
        let data = synthetic_superpack(&["libx.so"]);
        let report = sniff("libs.so", &data, None);
        assert!(report.members.iter().all(|m| m.role != MemberRole::NativeLibrary));
    }
}
