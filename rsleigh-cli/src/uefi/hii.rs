//! UEFI HII String Package and IFR (Internal Forms Representation) decoder.
//!
//! Ported and extended with HII String Package resolution from REA (`ML6/rea`, MIT License).

use super::{format_guid_le, read_u16_le, read_u32_le, sha256_hex};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct HiiVarstore {
    pub varstore_id: u16,
    pub guid: String,
    pub size: u16,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiiOption {
    pub value: u64,
    pub text_id: u16,
    pub text: Option<String>,
    pub flags: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiiQuestion {
    pub opcode: &'static str,
    pub question_id: u16,
    pub prompt_id: u16,
    pub prompt: Option<String>,
    pub help_id: u16,
    pub help: Option<String>,
    pub varstore_id: u16,
    pub varstore_name: Option<String>,
    pub var_offset: u16,
    pub width_bits: u8,
    pub options: Vec<HiiOption>,
    pub default_value: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiiForm {
    pub form_id: u16,
    pub title_id: u16,
    pub title: Option<String>,
    pub questions: Vec<HiiQuestion>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiiFormset {
    pub source_path: String,
    pub offset: usize,
    pub package_length: usize,
    pub guid: String,
    pub title_id: u16,
    pub title: Option<String>,
    pub varstores: Vec<HiiVarstore>,
    pub forms: Vec<HiiForm>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiiReport {
    pub image_sha256: String,
    pub formset_count: usize,
    pub question_count: usize,
    pub string_table_count: usize,
    pub formsets: Vec<HiiFormset>,
}

/// Parse all HII Form Packages (and pair them with adjacent/contained HII String Packages)
/// across raw firmware bytes and decompressed UEFI payloads.
pub fn scan_hii_image(
    data: &[u8],
    payloads: &[(String, Vec<u8>)],
    query: Option<&str>,
) -> HiiReport {
    let mut string_maps_by_source: HashMap<String, HashMap<u16, String>> = HashMap::new();
    let mut global_strings: HashMap<u16, String> = HashMap::new();
    let mut raw_formsets = Vec::new();
    let mut string_table_count = 0usize;

    let mut buffers: Vec<(&str, &[u8])> = Vec::with_capacity(1 + payloads.len());
    buffers.push(("raw-image", data));
    for (p, b) in payloads {
        buffers.push((p.as_str(), b.as_slice()));
    }

    for (src, buf) in &buffers {
        let strings = parse_string_packages_in_buffer(buf);
        if !strings.is_empty() {
            string_table_count += 1;
            let entry = string_maps_by_source
                .entry((*src).to_string())
                .or_default();
            for (id, text) in strings {
                entry.entry(id).or_insert_with(|| text.clone());
                global_strings.entry(id).or_insert(text);
            }
        }
        let compact = parse_compact_hii_in_buffer(buf, src);
        for (tokens, fs) in compact {
            if !tokens.is_empty() {
                string_table_count += 1;
                let entry = string_maps_by_source
                    .entry((*src).to_string())
                    .or_default();
                for (id, text) in tokens {
                    entry.entry(id).or_insert_with(|| text.clone());
                    global_strings.entry(id).or_insert(text);
                }
            }
            raw_formsets.push(fs);
        }
        let mut parsed = parse_form_packages_in_buffer(buf, src);
        raw_formsets.append(&mut parsed);
    }

    // Resolve StringIds against source-local string map first, then global string map.
    let needle = query.map(|q| q.to_ascii_lowercase());
    let mut formsets = Vec::new();
    let mut question_count = 0usize;

    for mut fs in raw_formsets {
        let local = string_maps_by_source.get(&fs.source_path);
        let lookup = |sid: u16| -> Option<String> {
            if sid == 0 {
                return None;
            }
            local
                .and_then(|m| m.get(&sid))
                .or_else(|| global_strings.get(&sid))
                .cloned()
        };

        fs.title = lookup(fs.title_id);
        let vs_names: HashMap<u16, String> = fs
            .varstores
            .iter()
            .map(|v| (v.varstore_id, v.name.clone()))
            .collect();

        let mut kept_forms = Vec::new();
        for mut form in fs.forms {
            form.title = lookup(form.title_id);
            let mut kept_questions = Vec::new();
            for mut q in form.questions {
                q.prompt = lookup(q.prompt_id);
                q.help = lookup(q.help_id);
                q.varstore_name = vs_names.get(&q.varstore_id).cloned();
                for opt in &mut q.options {
                    opt.text = lookup(opt.text_id);
                    if opt.text.is_none() && q.opcode == "CHECKBOX" {
                        opt.text = Some(if opt.value != 0 {
                            "Enabled".to_string()
                        } else {
                            "Disabled".to_string()
                        });
                    }
                }

                let matches = match needle.as_deref() {
                    None => true,
                    Some(pat) => {
                        q.prompt
                            .as_deref()
                            .is_some_and(|s| s.to_ascii_lowercase().contains(pat))
                            || q.help
                                .as_deref()
                                .is_some_and(|s| s.to_ascii_lowercase().contains(pat))
                            || q.varstore_name
                                .as_deref()
                                .is_some_and(|s| s.to_ascii_lowercase().contains(pat))
                            || q.options.iter().any(|o| {
                                o.text
                                    .as_deref()
                                    .is_some_and(|s| s.to_ascii_lowercase().contains(pat))
                            })
                            || format!("0x{:x}", q.var_offset).contains(pat)
                    }
                };
                if matches {
                    question_count += 1;
                    kept_questions.push(q);
                }
            }
            if !kept_questions.is_empty() || needle.is_none() {
                form.questions = kept_questions;
                kept_forms.push(form);
            }
        }
        if !kept_forms.is_empty() || needle.is_none() {
            fs.forms = kept_forms;
            formsets.push(fs);
        }
    }

    HiiReport {
        image_sha256: sha256_hex(data),
        formset_count: formsets.len(),
        question_count,
        string_table_count,
        formsets,
    }
}

/// Parse `EFI_HII_PACKAGE_STRINGS` (`Type == 0x04`) packages inside `buf`, prioritizing `en*` tables.
pub fn parse_string_packages_in_buffer(buf: &[u8]) -> HashMap<u16, String> {
    let mut en_map = HashMap::new();
    let mut other_map = HashMap::new();
    let mut pos = 0usize;
    while pos + 48 <= buf.len() {
        let header = read_u32_le(buf, pos).unwrap_or(0);
        let pkg_len = (header & 0x00FF_FFFF) as usize;
        let pkg_type = ((header >> 24) & 0xFF) as u8;
        if pkg_type == 0x04 && (48..=2_097_152).contains(&pkg_len) && pos + pkg_len <= buf.len() {
            let hdr_size = read_u32_le(buf, pos + 4).unwrap_or(0) as usize;
            let str_off = read_u32_le(buf, pos + 8).unwrap_or(0) as usize;
            let lang_off_u32 = read_u32_le(buf, pos + 12).unwrap_or(0) as usize;
            if hdr_size >= 40 && hdr_size <= pkg_len && str_off >= hdr_size && str_off < pkg_len {
                let lang_tag_opt = [46usize, lang_off_u32]
                    .into_iter()
                    .filter(|&off| (40..str_off).contains(&off))
                    .find_map(|off| {
                        let s = &buf[pos + off..pos + str_off];
                        let nul = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                        let tag = &s[..nul];
                        if (2..=32).contains(&nul)
                            && tag[0].is_ascii_alphabetic()
                            && tag.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
                        {
                            Some(String::from_utf8_lossy(tag).into_owned())
                        } else {
                            None
                        }
                    });
                if let Some(lang_tag) = lang_tag_opt {
                    let target = if lang_tag.eq_ignore_ascii_case("en")
                        || lang_tag.to_ascii_lowercase().starts_with("en-")
                    {
                        &mut en_map
                    } else {
                        &mut other_map
                    };
                    parse_sibt_blocks(&buf[pos + str_off..pos + pkg_len], target);
                    pos += pkg_len;
                    continue;
                }
            }
        }
        pos += 1;
    }
    if en_map.is_empty() {
        other_map
    } else {
        for (k, v) in other_map {
            en_map.entry(k).or_insert(v);
        }
        en_map
    }
}

fn parse_sibt_blocks(sibt: &[u8], out: &mut HashMap<u16, String>) {
    let mut p = 0usize;
    let mut sid: u16 = 1;
    while p < sibt.len() {
        let block_type = sibt[p];
        p += 1;
        match block_type {
            0x00 => break, // EFI_HII_SIBT_END
            0x01 => {
                // SIBT_SKIP1
                let count = *sibt.get(p).unwrap_or(&0) as u16;
                p += 1;
                sid = sid.saturating_add(count);
            }
            0x02 => {
                // SIBT_SKIP2
                let count = read_u16_le(sibt, p).unwrap_or(0);
                p += 2;
                sid = sid.saturating_add(count);
            }
            0x10..=0x13 => {
                // SCSU blocks with NULL-terminated UTF-8/ASCII payload; 0x11/0x13 precede 2-byte font idx
                if block_type == 0x11 || block_type == 0x13 {
                    p = (p + 2).min(sibt.len());
                }
                let start = p;
                while p < sibt.len() && sibt[p] != 0 {
                    p += 1;
                }
                if let Ok(text) = std::str::from_utf8(&sibt[start..p]) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && trimmed.chars().all(|c| !c.is_control()) {
                        out.entry(sid).or_insert_with(|| trimmed.to_string());
                    }
                }
                if p < sibt.len() {
                    p += 1;
                }
                sid = sid.saturating_add(1);
            }
            0x14 | 0x15 => {
                // EFI_HII_SIBT_STRING_UCS2 / STRING_UCS2_FONT
                if block_type == 0x15 {
                    p = (p + 2).min(sibt.len());
                }
                let mut units = Vec::new();
                while p + 2 <= sibt.len() {
                    let u = u16::from_le_bytes([sibt[p], sibt[p + 1]]);
                    p += 2;
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                let text = String::from_utf16_lossy(&units);
                if !text.is_empty() {
                    out.entry(sid).or_insert(text);
                }
                sid = sid.saturating_add(1);
            }
            0x20 => {
                // SIBT_DUPLICATE: StringId u16
                if let Some(orig) = read_u16_le(sibt, p) {
                    if let Some(val) = out.get(&orig).cloned() {
                        out.entry(sid).or_insert(val);
                    }
                }
                p += 2;
                sid = sid.saturating_add(1);
            }
            _ => break,
        }
    }
}

/// Parse `EFI_HII_PACKAGE_FORMS` (`Type == 0x02`) packages in `buf`.
pub fn parse_form_packages_in_buffer(buf: &[u8], source_path: &str) -> Vec<HiiFormset> {
    let mut results = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= buf.len() {
        let header = read_u32_le(buf, pos).unwrap_or(0);
        let pkg_len = (header & 0x00FF_FFFF) as usize;
        let pkg_type = ((header >> 24) & 0xFF) as u8;
        if pkg_type == 0x02 && (32..=2_097_152).contains(&pkg_len) && pos + pkg_len <= buf.len() {
            if buf.get(pos + 4) == Some(&0x0E) {
                let op0_len = (buf[pos + 5] & 0x7F) as usize;
                if op0_len >= 24 && pos + 4 + op0_len <= pos + pkg_len {
                    // Compact AMI/Framework formsets use a 36-byte FORM_SET and
                    // are decoded by parse_compact_hii_in_buffer; do not feed
                    // them to the standard EfiFormSet decoder.
                    let compact_candidate = op0_len >= 36
                        && buf[pos + 4] == 0x0E
                        && buf[pos + 4 + 18..pos + 4 + 20]
                            .iter()
                            .any(|&b| b != 0);
                    if !compact_candidate {
                        if let Some(fs) =
                            decode_formset(&buf[pos + 4..pos + pkg_len], source_path, pos, pkg_len)
                        {
                            // Reject false-positive package headers that decode
                            // to an empty formset with no forms at all.
                            if !fs.forms.is_empty() {
                                results.push(fs);
                                pos += pkg_len;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }
    results
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Formset,
    Form,
    Question(usize),
    Other,
}

fn decode_formset(
    op_stream: &[u8],
    source_path: &str,
    offset: usize,
    package_length: usize,
) -> Option<HiiFormset> {
    let mut p = 0usize;
    let mut scope_stack: Vec<ScopeKind> = Vec::new();
    let mut formset_guid = String::new();
    let mut formset_title_id = 0u16;
    let mut varstores = Vec::new();
    let mut forms: Vec<HiiForm> = Vec::new();

    while p + 2 <= op_stream.len() {
        let opcode = op_stream[p];
        let b1 = op_stream[p + 1];
        let scope_open = (b1 & 0x80) != 0;
        let op_len = (b1 & 0x7F) as usize;
        if op_len < 2 || p + op_len > op_stream.len() {
            break;
        }
        let op = &op_stream[p..p + op_len];
        let mut pushed_scope = ScopeKind::Other;

        match opcode {
            0x0E if op_len >= 24 => {
                // EFI_IFR_FORM_SET
                formset_guid = format_guid_le(&op[2..18]).unwrap_or_default();
                formset_title_id = read_u16_le(op, 18).unwrap_or(0);
                pushed_scope = ScopeKind::Formset;
            }
            0x24 if op_len >= 23 => {
                // EFI_IFR_VARSTORE
                let guid = format_guid_le(&op[2..18]).unwrap_or_default();
                let varstore_id = read_u16_le(op, 18).unwrap_or(0);
                let size = read_u16_le(op, 20).unwrap_or(0);
                let name_bytes = &op[22..];
                let end = name_bytes.iter().position(|&c| c == 0).unwrap_or(name_bytes.len());
                let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
                varstores.push(HiiVarstore {
                    varstore_id,
                    guid,
                    size,
                    name,
                });
            }
            0x26 if op_len >= 27 => {
                // EFI_IFR_VARSTORE_EFI
                let guid = format_guid_le(&op[10..26]).unwrap_or_default();
                let varstore_id = read_u16_le(op, 2).unwrap_or(0);
                let size = read_u16_le(op, 26).unwrap_or(0);
                let name = if op_len > 28 {
                    let nb = &op[28..];
                    let end = nb.iter().position(|&c| c == 0).unwrap_or(nb.len());
                    String::from_utf8_lossy(&nb[..end]).into_owned()
                } else {
                    String::new()
                };
                varstores.push(HiiVarstore {
                    varstore_id,
                    guid,
                    size,
                    name,
                });
            }
            0x01 if op_len >= 6 => {
                // EFI_IFR_FORM
                let form_id = read_u16_le(op, 2).unwrap_or(0);
                let title_id = read_u16_le(op, 4).unwrap_or(0);
                forms.push(HiiForm {
                    form_id,
                    title_id,
                    title: None,
                    questions: Vec::new(),
                });
                pushed_scope = ScopeKind::Form;
            }
            0x05 | 0x06 | 0x07 if op_len >= 15 => {
                // ONE_OF (0x05), CHECKBOX (0x06), NUMERIC (0x07)
                // Standard QuestionHeader starts at op[2..14]: Prompt(u16@2), Help(u16@4), QuestionId(u16@6), VarStoreId(u16@8), VarOffset(u16@10), Flags(u8@12), StorageWidth?
                let prompt_id = read_u16_le(op, 2).unwrap_or(0);
                let help_id = read_u16_le(op, 4).unwrap_or(0);
                let question_id = read_u16_le(op, 6).unwrap_or(0);
                let varstore_id = read_u16_le(op, 8).unwrap_or(0);
                let var_offset = read_u16_le(op, 10).unwrap_or(0);
                let flags = op.get(14).copied().unwrap_or(0);
                let width_bits = match flags & 0x03 {
                    0 => 8,
                    1 => 16,
                    2 => 32,
                    _ => 64,
                };
                let op_name = match opcode {
                    0x05 => "ONE_OF",
                    0x06 => "CHECKBOX",
                    _ => "NUMERIC",
                };
                if let Some(form) = forms.last_mut() {
                    let q_idx = form.questions.len();
                    form.questions.push(HiiQuestion {
                        opcode: op_name,
                        question_id,
                        prompt_id,
                        prompt: None,
                        help_id,
                        help: None,
                        varstore_id,
                        varstore_name: None,
                        var_offset,
                        width_bits,
                        options: Vec::new(),
                        default_value: None,
                        min: None,
                        max: None,
                        step: None,
                    });
                    pushed_scope = ScopeKind::Question(q_idx);
                }
            }
            0x09 if op_len >= 6 => {
                // EFI_IFR_ONE_OF_OPTION
                let text_id = read_u16_le(op, 2).unwrap_or(0);
                let flags = op[4];
                let val_type = op[5];
                let value = match val_type {
                    0 => op.get(6).copied().unwrap_or(0) as u64,
                    1 => read_u16_le(op, 6).unwrap_or(0) as u64,
                    2 => read_u32_le(op, 6).unwrap_or(0) as u64,
                    _ => op
                        .get(6..14)
                        .and_then(|s| s.try_into().ok())
                        .map(u64::from_le_bytes)
                        .unwrap_or(0),
                };
                if let Some(ScopeKind::Question(q_idx)) = scope_stack.last().copied() {
                    if let Some(q) = forms.last_mut().and_then(|f| f.questions.get_mut(q_idx)) {
                        q.options.push(HiiOption {
                            value,
                            text_id,
                            text: None,
                            flags,
                        });
                    }
                }
            }
            0x5B if op_len >= 6 => {
                // EFI_IFR_DEFAULT
                let val_type = op[4];
                let val = match val_type {
                    0 => op.get(5).copied().unwrap_or(0) as u64,
                    1 => read_u16_le(op, 5).unwrap_or(0) as u64,
                    2 => read_u32_le(op, 5).unwrap_or(0) as u64,
                    _ => 0,
                };
                if let Some(ScopeKind::Question(q_idx)) = scope_stack.last().copied() {
                    if let Some(q) = forms.last_mut().and_then(|f| f.questions.get_mut(q_idx)) {
                        q.default_value.get_or_insert(val);
                    }
                }
            }
            0x29 => {
                // EFI_IFR_END
                let _ = scope_stack.pop();
            }
            _ => {}
        }

        if scope_open && opcode != 0x29 {
            scope_stack.push(pushed_scope);
        }
        p += op_len;
    }

    if formset_guid.is_empty() {
        return None;
    }
    Some(HiiFormset {
        source_path: source_path.to_string(),
        offset,
        package_length,
        guid: formset_guid,
        title_id: formset_title_id,
        title: None,
        varstores,
        forms,
    })
}

/// Read one UTF-16LE NUL-terminated token at `pos`, stopping at `limit`.
/// Returns `(next_offset, text)` when a terminator is found before `limit`.
fn read_compact_token(buf: &[u8], pos: usize, limit: usize) -> Option<(usize, String)> {
    let mut p = pos;
    let mut units: Vec<u16> = Vec::new();
    while p + 2 <= limit {
        let u = u16::from_le_bytes([buf[p], buf[p + 1]]);
        p += 2;
        if u == 0 {
            return Some((p, String::from_utf16_lossy(&units)));
        }
        if units.len() >= 2048
            || u == 0xFFFE
            || u == 0xFFFF
            || (0xD800..=0xDFFF).contains(&u)
            || (u < 0x20 && !matches!(u, 0x09 | 0x0A | 0x0D | 0x1B))
            || u == 0x7F
        {
            return None;
        }
        units.push(u);
    }
    None
}

/// Locate a compact Framework HII UTF-16LE string table ending shortly before
/// `before`. Tokens are NUL-separated; token id 1 starts at the first real
/// string (the leading language code such as `eng` is skipped when present).
fn find_compact_string_table(
    buf: &[u8],
    before: usize,
) -> Option<(usize, usize, HashMap<u16, String>)> {
    const MAX_TABLE_LOOKBACK: usize = 4 * 1024 * 1024;
    const MAX_METADATA_GAP: usize = 4096;
    const MAX_CONSECUTIVE_EMPTY: usize = 2;
    let start_scan = before.saturating_sub(MAX_TABLE_LOOKBACK) & !1;
    let mut best: Option<(usize, usize, usize, Vec<String>)> = None;
    let mut p = start_scan;
    while p + 2 <= before {
        let at_boundary = p == start_scan
            || (p >= 2 && buf[p - 2] == 0 && buf[p - 1] == 0);
        if !at_boundary {
            p += 2;
            continue;
        }
        let mut q = p;
        let mut tokens: Vec<String> = Vec::new();
        let mut nonempty = 0usize;
        let mut consecutive_empty = 0usize;
        while let Some((next, text)) = read_compact_token(buf, q, before) {
            if next <= q {
                break;
            }
            if text.is_empty() {
                consecutive_empty += 1;
                if consecutive_empty > MAX_CONSECUTIVE_EMPTY {
                    break;
                }
            } else {
                consecutive_empty = 0;
                nonempty += 1;
            }
            tokens.push(text);
            q = next;
            // A table never has megabytes of tokens; cap defensive scanning.
            if tokens.len() > 200_000 {
                break;
            }
        }
        let run_end = q;
        if nonempty >= 5
            && run_end <= before
            && before - run_end <= MAX_METADATA_GAP
            && tokens.len() >= 5
        {
            let score = (nonempty, tokens.len(), p);
            if best
                .as_ref()
                .map(|(bn, bt, _, _)| (nonempty, tokens.len()) > (*bn, *bt))
                .unwrap_or(true)
            {
                best = Some((score.0, score.1, p, tokens.clone()));
            }
            p = run_end.max(p + 2);
            continue;
        }
        p += 2;
    }
    let (_, _, start, mut tokens) = best?;
    // The compact package stores a language code token (e.g. "eng") before
    // StringId 1 (the language name). Drop it when it looks like one.
    if let Some(first) = tokens.first() {
        let looks_lang = (2..=16).contains(&first.len())
            && first
                .chars()
                .all(|c| c.is_ascii_alphabetic() || c == '-' || c == '_');
        if looks_lang && tokens.get(1).is_some_and(|s| !s.is_empty()) {
            tokens.remove(0);
        }
    }
    let mut map: HashMap<u16, String> = HashMap::new();
    let mut score_tokens = 0usize;
    for (i, text) in tokens.into_iter().enumerate() {
        score_tokens += text.len() * 2 + 2;
        let id = (i + 1) as u16;
        map.insert(id, text);
    }
    Some((start, start + score_tokens, map))
}

fn looks_like_compact_formset(buf: &[u8], pos: usize) -> bool {
    if pos + 36 > buf.len() || buf[pos] != 0x0E || (buf[pos + 1] & 0x7F) != 36 {
        return false;
    }
    let title = read_u16_le(buf, pos + 18).unwrap_or(0);
    let help = read_u16_le(buf, pos + 20).unwrap_or(0);
    let guid_nonzero = buf[pos + 2..pos + 18].iter().any(|&b| b != 0);
    guid_nonzero && title > 0 && title <= 8192 && help <= 8192
}

/// Decode compact AMI Aptio IV / Framework HII IFR streams (ONE_OF len 9,
/// CHECK_BOX len 12, NUMERIC len 20, ONE_OF_OPTION len 9) found in raw
/// buffers or decompressed payloads. This encoding is not standard
/// EFI_IFR; it embeds multiple FORM_SET fragments in one blob.
pub fn parse_compact_hii_in_buffer(
    buf: &[u8],
    source_path: &str,
) -> Vec<(HashMap<u16, String>, HiiFormset)> {
    let mut results = Vec::new();
    let max_len = buf.len().min(64 * 1024 * 1024);
    let mut searched = 0usize;
    while searched + 36 <= max_len {
        // Find the next plausible compact FORM_SET start.
        let rel = match buf[searched..max_len]
            .windows(2)
            .position(|w| w[0] == 0x0E && (w[1] & 0x7F) == 36)
        {
            Some(r) => r,
            None => break,
        };
        let cand = searched + rel;
        searched = cand + 2;
        if !looks_like_compact_formset(buf, cand) {
            continue;
        }
        let Some((_tbl_start, _tbl_end, strings)) = find_compact_string_table(buf, cand) else {
            continue;
        };
        let (fs_opt, consumed_to) = decode_compact_stream(buf, cand, &strings, source_path);
        let Some(mut fs) = fs_opt else {
            continue;
        };
        fs.package_length = consumed_to.saturating_sub(cand);
        results.push((strings, fs));
        // The stream spans the remainder of the compact blob; avoid scanning
        // the same blob again for nested fragment headers.
        break;
    }
    results
}

fn decode_compact_stream(
    buf: &[u8],
    start: usize,
    _strings: &HashMap<u16, String>,
    source_path: &str,
) -> (Option<HiiFormset>, usize) {
    let mut formset_guid = String::new();
    let mut formset_title_id = 0u16;
    let mut vars_map: HashMap<u16, HiiVarstore> = HashMap::new();
    let mut forms: Vec<HiiForm> = Vec::new();
    let mut cur_form_id = 0u16;
    let mut cur_varstore_id: u16 = 0;
    let mut cur_question: Option<HiiQuestion> = None;
    let mut seen: std::collections::HashSet<(u16, u16, u16)> = std::collections::HashSet::new();
    let mut p = start;
    let end = buf.len();
    let mut max_pos = start;

    while p + 2 <= end {
        let op = buf[p];
        let ln = (buf[p + 1] & 0x7F) as usize;
        if ln < 2 || p + ln > end {
            p += 1;
            continue;
        }
        let b = &buf[p..p + ln];
        match op {
            0x0E if ln >= 24 => {
                if formset_guid.is_empty() {
                    formset_guid = format_guid_le(&b[2..18]).unwrap_or_default();
                    formset_title_id = read_u16_le(b, 18).unwrap_or(0);
                }
            }
            0x24 if ln >= 23 => {
                let guid = format_guid_le(&b[2..18]).unwrap_or_default();
                let varstore_id = read_u16_le(b, 18).unwrap_or(0);
                let size = read_u16_le(b, 20).unwrap_or(0);
                let name_bytes = &b[22..];
                let name_end = name_bytes
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(name_bytes.len());
                let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
                vars_map.entry(varstore_id).or_insert(HiiVarstore {
                    varstore_id,
                    guid,
                    size,
                    name,
                });
            }
            0x25 if ln >= 4 => {
                cur_varstore_id = read_u16_le(b, 2).unwrap_or(cur_varstore_id);
            }
            0x01 if ln >= 6 => {
                // Flush the active question (Python parser flushes on FORM).
                if let Some(q) = cur_question.take() {
                    // push into form below
                    let key = (q.var_offset, q.prompt_id, cur_form_id);
                    if seen.insert(key) {
                        if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                            form.questions.push(q);
                        }
                    }
                }
                cur_form_id = read_u16_le(b, 2).unwrap_or(0);
                let cur_form_title_id = read_u16_le(b, 4).unwrap_or(0);
                if !forms.iter().any(|f| f.form_id == cur_form_id) {
                    forms.push(HiiForm {
                        form_id: cur_form_id,
                        title_id: cur_form_title_id,
                        title: None,
                        questions: Vec::new(),
                    });
                }
            }
            0x05 if ln == 9 => {
                if let Some(q) = cur_question.take() {
                    let key = (q.var_offset, q.prompt_id, cur_form_id);
                    if seen.insert(key) {
                        if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                            form.questions.push(q);
                        }
                    }
                }
                let var_offset = read_u16_le(b, 2).unwrap_or(0);
                let width = b[4];
                let prompt_id = read_u16_le(b, 5).unwrap_or(0);
                let help_id = read_u16_le(b, 7).unwrap_or(0);
                cur_question = Some(HiiQuestion {
                    opcode: "ONE_OF",
                    question_id: 0,
                    prompt_id,
                    prompt: None,
                    help_id,
                    help: None,
                    varstore_id: cur_varstore_id,
                    varstore_name: None,
                    var_offset,
                    width_bits: width.saturating_mul(8),
                    options: Vec::new(),
                    default_value: None,
                    min: None,
                    max: None,
                    step: None,
                });
            }
            0x06 if ln == 12 => {
                if let Some(q) = cur_question.take() {
                    let key = (q.var_offset, q.prompt_id, cur_form_id);
                    if seen.insert(key) {
                        if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                            form.questions.push(q);
                        }
                    }
                }
                let var_offset = read_u16_le(b, 2).unwrap_or(0);
                let width = b[4];
                let prompt_id = read_u16_le(b, 5).unwrap_or(0);
                let help_id = read_u16_le(b, 7).unwrap_or(0);
                cur_question = Some(HiiQuestion {
                    opcode: "CHECKBOX",
                    question_id: 0,
                    prompt_id,
                    prompt: None,
                    help_id,
                    help: None,
                    varstore_id: cur_varstore_id,
                    varstore_name: None,
                    var_offset,
                    width_bits: width.saturating_mul(8),
                    options: vec![
                        HiiOption {
                            value: 0,
                            text_id: 0,
                            text: None,
                            flags: 0,
                        },
                        HiiOption {
                            value: 1,
                            text_id: 0,
                            text: None,
                            flags: 0,
                        },
                    ],
                    default_value: None,
                    min: None,
                    max: None,
                    step: None,
                });
            }
            0x07 if ln == 20 => {
                if let Some(q) = cur_question.take() {
                    let key = (q.var_offset, q.prompt_id, cur_form_id);
                    if seen.insert(key) {
                        if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                            form.questions.push(q);
                        }
                    }
                }
                let var_offset = read_u16_le(b, 2).unwrap_or(0);
                let width = b[4];
                let prompt_id = read_u16_le(b, 5).unwrap_or(0);
                let help_id = read_u16_le(b, 7).unwrap_or(0);
                let minv = read_u16_le(b, 12).unwrap_or(0) as u64;
                let maxv = read_u16_le(b, 14).unwrap_or(0) as u64;
                let stepv = read_u16_le(b, 16).unwrap_or(0) as u64;
                let defv = read_u16_le(b, 18).unwrap_or(0) as u64;
                cur_question = Some(HiiQuestion {
                    opcode: "NUMERIC",
                    question_id: 0,
                    prompt_id,
                    prompt: None,
                    help_id,
                    help: None,
                    varstore_id: cur_varstore_id,
                    varstore_name: None,
                    var_offset,
                    width_bits: width.saturating_mul(8),
                    options: Vec::new(),
                    default_value: Some(defv),
                    min: Some(minv),
                    max: Some(maxv),
                    step: Some(stepv),
                });
            }
            0x09 if ln == 9 => {
                if let Some(q) = cur_question.as_mut() {
                    if q.opcode == "ONE_OF" {
                        let text_id = read_u16_le(b, 2).unwrap_or(0);
                        let value = read_u16_le(b, 4).unwrap_or(0) as u64;
                        let flags = b[6];
                        q.options.push(HiiOption {
                            value,
                            text_id,
                            text: None,
                            flags,
                        });
                    }
                }
            }
            0x0F if ln >= 11 => {
                if let Some(q) = cur_question.take() {
                    let key = (q.var_offset, q.prompt_id, cur_form_id);
                    if seen.insert(key) {
                        if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                            form.questions.push(q);
                        }
                    }
                }
            }
            0x10 | 0x18 | 0x29 | 0x02 | 0x03 | 0x0E | 0x24 | 0x26 | 0x25 => {
                let flush = match cur_question.as_ref() {
                    Some(q) if !q.options.is_empty() => true,
                    Some(_) => op == 0x10 || op == 0x29,
                    None => false,
                };
                if flush {
                    if let Some(q) = cur_question.take() {
                        let key = (q.var_offset, q.prompt_id, cur_form_id);
                        if seen.insert(key) {
                            if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                                form.questions.push(q);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        p += ln;
        max_pos = p;
    }
    // Final flush into current form.
    if let Some(q) = cur_question.take() {
        let key = (q.var_offset, q.prompt_id, cur_form_id);
        if seen.insert(key) {
            if let Some(form) = forms.iter_mut().find(|f| f.form_id == cur_form_id) {
                form.questions.push(q);
            }
        }
    }
    if formset_guid.is_empty() || forms.is_empty() {
        return (None, max_pos);
    }
    let varstores: Vec<HiiVarstore> = vars_map.into_values().collect();
    (
        Some(HiiFormset {
            source_path: source_path.to_string(),
            offset: start,
            package_length: max_pos.saturating_sub(start),
            guid: formset_guid,
            title_id: formset_title_id,
            title: None,
            varstores,
            forms,
        }),
        max_pos,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ifr_formset_varstore_oneof_and_ucs2_strings() {
        // Build minimal String package (pkgType 0x04)
        let mut sibt = Vec::new();
        for s in ["SetupTitle", "FormTitle", "USB Port", "Disabled", "Enabled"] {
            sibt.push(0x14); // UCS2 string
            for u in s.encode_utf16() {
                sibt.extend_from_slice(&u.to_le_bytes());
            }
            sibt.extend_from_slice(&0u16.to_le_bytes());
        }
        sibt.push(0x00); // SIBT_END
        let hdr_size = 48u32;
        let lang_off = 44u32;
        let str_pkg_len = hdr_size as usize + sibt.len();
        let mut pkg_str = vec![0u8; str_pkg_len];
        let hdr_u32 = (0x04u32 << 24) | (str_pkg_len as u32);
        pkg_str[0..4].copy_from_slice(&hdr_u32.to_le_bytes());
        pkg_str[4..8].copy_from_slice(&hdr_size.to_le_bytes());
        pkg_str[8..12].copy_from_slice(&hdr_size.to_le_bytes()); // stringInfoOffset
        pkg_str[12..16].copy_from_slice(&lang_off.to_le_bytes());
        pkg_str[44..47].copy_from_slice(b"en\0");
        pkg_str[48..].copy_from_slice(&sibt);

        // Build minimal Form package (pkgType 0x02)
        let mut ops = Vec::new();
        // FORM_SET (0x0E, len 24, scope=1)
        let mut fs = vec![0u8; 24];
        fs[0] = 0x0E;
        fs[1] = 0x80 | 24;
        fs[2..18].fill(0x22);
        fs[18..20].copy_from_slice(&1u16.to_le_bytes()); // SetupTitle
        ops.extend_from_slice(&fs);
        // VARSTORE (0x24, len 28, Setup)
        let mut vs = vec![0u8; 28];
        vs[0] = 0x24;
        vs[1] = 28;
        vs[2..18].fill(0x33);
        vs[18..20].copy_from_slice(&0x0001u16.to_le_bytes());
        vs[20..22].copy_from_slice(&0x0200u16.to_le_bytes());
        vs[22..28].copy_from_slice(b"Setup\0");
        ops.extend_from_slice(&vs);
        // FORM (0x01, len 6, scope=1)
        ops.extend_from_slice(&[0x01, 0x86, 0x01, 0x00, 0x02, 0x00]);
        // ONE_OF (0x05, len 15, scope=1, prompt=3, qid=1, vs=1, off=0x00bb)
        let mut q = vec![0u8; 15];
        q[0] = 0x05;
        q[1] = 0x8F;
        q[2..4].copy_from_slice(&3u16.to_le_bytes());
        q[4..6].copy_from_slice(&0u16.to_le_bytes());
        q[6..8].copy_from_slice(&1u16.to_le_bytes());
        q[8..10].copy_from_slice(&1u16.to_le_bytes());
        q[10..12].copy_from_slice(&0x00BBu16.to_le_bytes());
        ops.extend_from_slice(&q);
        // Options 4=Disabled(0), 5=Enabled(1)
        ops.extend_from_slice(&[0x09, 0x07, 4, 0, 0x10, 0, 0]);
        ops.extend_from_slice(&[0x09, 0x07, 5, 0, 0x00, 0, 1]);
        // END x3
        ops.extend_from_slice(&[0x29, 0x02, 0x29, 0x02, 0x29, 0x02]);

        let fp_len = 4 + ops.len();
        let mut blob = pkg_str;
        // Align to 4
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        blob.extend_from_slice(&(((0x02u32 << 24) | (fp_len as u32)).to_le_bytes()));
        blob.extend_from_slice(&ops);

        let report = scan_hii_image(&blob, &[], Some("usb"));
        assert_eq!(report.formset_count, 1);
        assert_eq!(report.question_count, 1);
        let q0 = &report.formsets[0].forms[0].questions[0];
        assert_eq!(q0.prompt.as_deref(), Some("USB Port"));
        assert_eq!(q0.var_offset, 0x00BB);
        assert_eq!(q0.options[0].text.as_deref(), Some("Disabled"));
        assert_eq!(q0.options[0].value, 0);
        assert_eq!(q0.options[1].text.as_deref(), Some("Enabled"));
        assert_eq!(q0.options[1].value, 1);
    }
}
