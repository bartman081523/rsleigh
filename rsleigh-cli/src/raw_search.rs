//! Batch byte-string search for raw firmware images.
//!
//! Indicator sets and attack-surface keyword catalogs can contain thousands of
//! patterns. Running one process per query is both slow and loses the
//! cross-segment context, so the raw engine compiles the query list into a
//! sparse Aho-Corasick automaton and scans each segment once.
//!
//! Matching is ASCII case-insensitive. Per query, all match occurrences are
//! counted and a bounded deterministic reservoir sample of match addresses is
//! kept so very common tokens do not dominate output. For ARM32 segments the
//! sampled matches are resolved against static data-reference sites
//! (MOVW/MOVT, literal-pool loads and ADR) using binary search over
//! value-sorted tables, which keeps resolution cheap even on large images.

use crate::arm32_raw;
use crate::raw_layout::RawSegment;
use rsleigh_api::Architecture;
use serde_json::{json, Value};
use std::collections::VecDeque;

/// Reference window (bytes) around a string match for static ARM32 data refs.
const REF_WINDOW: u64 = 64;

/// One query compiled into the matcher.
#[derive(Clone, Debug)]
pub struct SearchQuery {
    pub id: String,
    pub pattern: Vec<u8>,
    pub kind: String,
    /// Human-readable pattern (the original text, hex digest, or constant).
    pub display: String,
    /// Binary queries match exact bytes (hashes, constants) instead of
    /// ASCII case-insensitive strings.
    pub binary: bool,
}

struct SampleHit {
    match_at: u64,
    length: usize,
    segment: String,
}

/// Per-query accumulated result.
#[derive(Clone, Debug)]
pub struct QueryResult {
    pub id: String,
    pub kind: String,
    pub pattern: String,
    pub match_count: usize,
    pub matches: Vec<Value>,
}

/// Result of a batch scan.
#[derive(Clone, Debug)]
pub struct BatchSearchResult {
    pub queries: usize,
    pub matched_queries: usize,
    pub results: Vec<QueryResult>,
    pub total_matches: usize,
    pub total_bytes: usize,
    pub max_hits_per_query: usize,
}

struct Automaton {
    /// Sparse trie edges per state: (byte, next state), sorted by byte.
    edges: Vec<Vec<(u8, u32)>>,
    failure: Vec<u32>,
    outputs: Vec<Vec<usize>>,
    root_next: [u32; 256],
    fold_case: bool,
}

impl Automaton {
    fn build(patterns: &[Vec<u8>], fold_case: bool) -> Self {
        let mut edges: Vec<Vec<(u8, u32)>> = vec![Vec::new()];
        let mut outputs: Vec<Vec<usize>> = vec![Vec::new()];
        for (pattern_index, pattern) in patterns.iter().enumerate() {
            let mut state = 0usize;
            for &raw_byte in pattern {
                let byte = if fold_case {
                    raw_byte.to_ascii_lowercase()
                } else {
                    raw_byte
                };
                let next = edges[state]
                    .iter()
                    .find(|(b, _)| *b == byte)
                    .map(|(_, n)| *n as usize);
                let next = match next {
                    Some(n) => n,
                    None => {
                        edges.push(Vec::new());
                        outputs.push(Vec::new());
                        let created = (edges.len() - 1) as u32;
                        edges[state].push((byte, created));
                        edges[state].sort_by_key(|(b, _)| *b);
                        created as usize
                    }
                };
                state = next;
            }
            outputs[state].push(pattern_index);
        }
        let states = edges.len();
        let mut failure = vec![0u32; states];
        let mut queue: VecDeque<usize> = VecDeque::new();
        let mut root_next = [0u32; 256];
        for &(byte, next) in &edges[0] {
            root_next[byte as usize] = next;
            queue.push_back(next as usize);
        }
        while let Some(state) = queue.pop_front() {
            let children: Vec<(u8, u32)> = edges[state].clone();
            for (byte, next_u32) in children {
                let next = next_u32 as usize;
                let mut fail = failure[state] as usize;
                loop {
                    let candidate = lookup(&edges[fail], byte);
                    if candidate != 0 {
                        if candidate as usize != next {
                            failure[next] = candidate;
                        }
                        break;
                    }
                    if fail == 0 {
                        break;
                    }
                    fail = failure[fail] as usize;
                }
                if !outputs[failure[next] as usize].is_empty() {
                    let inherited = outputs[failure[next] as usize].clone();
                    outputs[next].extend(inherited);
                }
                queue.push_back(next);
            }
        }
        Automaton {
            edges,
            failure,
            outputs,
            root_next,
            fold_case,
        }
    }

    /// Advance the automaton one byte.
    #[inline]
    fn step(&self, mut state: usize, byte: u8) -> usize {
        let effective = if self.fold_case {
            byte.to_ascii_lowercase()
        } else {
            byte
        };
        loop {
            if state == 0 {
                return self.root_next[effective as usize] as usize;
            }
            let next = lookup(&self.edges[state], effective);
            if next != 0 {
                return next as usize;
            }
            state = self.failure[state] as usize;
        }
    }
}

#[inline]
fn lookup(edges: &[(u8, u32)], byte: u8) -> u32 {
    for &(b, next) in edges {
        if b == byte {
            return next;
        }
    }
    0
}

/// Deterministic mixing function for reservoir sampling.
#[inline]
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

/// Parse a query file: one query per line. Lines may be `kind<TAB>id<TAB>query`
/// or a bare query string; blank lines and `#` comments are ignored.
///
/// Binary query kinds: `sha256`, `sha1`, `md5`, `cert_sha256`, `cert_sha1`,
/// `cert_md5`, `binary` expect a hex string (decoded to exact bytes), and
/// `const` expects a hex value (encoded as little-endian 32/64-bit bytes).
/// All other kinds are ASCII case-insensitive string queries. Identical
/// patterns within the same kind keep the first metadata record; distinct
/// kinds are preserved so callers can qualify each hit independently.
pub fn parse_query_file(content: &str) -> Vec<SearchQuery> {
    let mut seen: std::collections::BTreeSet<(bool, String, String)> =
        std::collections::BTreeSet::new();
    let mut queries: Vec<SearchQuery> = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        let (kind, id, query) = if parts.len() >= 3 {
            (
                parts[0].trim().to_string(),
                parts[1].trim().to_string(),
                parts[2..].join("\t").trim().to_string(),
            )
        } else {
            (
                "string".to_string(),
                format!("q{}", queries.len()),
                line.trim().to_string(),
            )
        };
        let mut binary = false;
        let pattern: Vec<u8> = match kind.as_str() {
            "sha256" | "sha1" | "md5" | "cert_sha256" | "cert_sha1" | "cert_md5" | "binary" => {
                let hex = query
                    .strip_prefix("0x")
                    .or_else(|| query.strip_prefix("0X"))
                    .unwrap_or(&query);
                if hex.len() < 8 || hex.len() % 2 != 0 {
                    continue;
                }
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                let mut valid = true;
                for pair in hex.as_bytes().chunks(2) {
                    let high = (pair[0] as char).to_digit(16);
                    let low = (pair[1] as char).to_digit(16);
                    match (high, low) {
                        (Some(h), Some(l)) => bytes.push(((h << 4) | l) as u8),
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if !valid {
                    continue;
                }
                binary = true;
                bytes
            }
            "const" => {
                let stripped = query
                    .strip_prefix("0x")
                    .or_else(|| query.strip_prefix("0X"))
                    .unwrap_or(&query);
                let Ok(value) = u64::from_str_radix(stripped, 16) else {
                    continue;
                };
                binary = true;
                if value <= u32::MAX as u64 {
                    (value as u32).to_le_bytes().to_vec()
                } else {
                    value.to_le_bytes().to_vec()
                }
            }
            _ => {
                if query.len() < 2 {
                    continue;
                }
                query.clone().into_bytes()
            }
        };
        if pattern.len() < 2 {
            continue;
        }
        let display = if kind == "binary"
            || kind.starts_with("cert_")
            || matches!(kind.as_str(), "sha256" | "sha1" | "md5")
        {
            query
                .strip_prefix("0x")
                .or_else(|| query.strip_prefix("0X"))
                .unwrap_or(&query)
                .to_ascii_lowercase()
        } else {
            query.clone()
        };
        // Deduplicate identical byte patterns within the same search mode.
        // Keep the first metadata record, but do not collapse a binary digest
        // query with a same-spelled text query (or distinct kinds such as
        // `lateral` and `radio_surface`) because their results are qualified
        // differently by callers.
        let dedup_key = if binary {
            (true, kind.clone(), display.clone())
        } else {
            (false, kind.clone(), query.to_ascii_lowercase())
        };
        if seen.contains(&dedup_key) {
            continue;
        }
        seen.insert(dedup_key);
        queries.push(SearchQuery {
            id,
            pattern,
            kind,
            display,
            binary,
        });
    }
    queries
}

/// Run a batch search over all scannable segments. Every query match occurrence
/// is counted; at most `max_hits_per_query` match sites per query are retained
/// via deterministic reservoir sampling and resolved to ARM32 reference sites.
pub fn batch_search(
    arch: Architecture,
    segments: &[RawSegment],
    queries: &[SearchQuery],
    max_hits_per_query: usize,
) -> BatchSearchResult {
    let max_hits_per_query = max_hits_per_query.max(1);
    let total_bytes: usize = segments.iter().map(|s| s.data.len()).sum();
    if queries.is_empty() || total_bytes == 0 {
        return BatchSearchResult {
            queries: queries.len(),
            matched_queries: 0,
            results: Vec::new(),
            total_matches: 0,
            total_bytes,
            max_hits_per_query,
        };
    }
    let string_indices: Vec<usize> = queries
        .iter()
        .enumerate()
        .filter(|(_, q)| !q.binary)
        .map(|(i, _)| i)
        .collect();
    let binary_indices: Vec<usize> = queries
        .iter()
        .enumerate()
        .filter(|(_, q)| q.binary)
        .map(|(i, _)| i)
        .collect();
    let string_automaton = if string_indices.is_empty() {
        None
    } else {
        let patterns: Vec<Vec<u8>> = string_indices
            .iter()
            .map(|&i| queries[i].pattern.clone())
            .collect();
        Some(Automaton::build(&patterns, true))
    };
    let binary_automaton = if binary_indices.is_empty() {
        None
    } else {
        let patterns: Vec<Vec<u8>> = binary_indices
            .iter()
            .map(|&i| queries[i].pattern.clone())
            .collect();
        Some(Automaton::build(&patterns, false))
    };

    // Precompute ARM32 data-reference tables once (each scan is O(segment size)),
    // then sort value-sorted clones for binary-search lookup.
    let (pairs_by_value, lits_by_value, adrs_by_value) = if matches!(arch, Architecture::ARM32) {
        let mut pairs = Vec::new();
        let mut lits = Vec::new();
        let mut adrs = Vec::new();
        for seg in segments {
            if matches!(seg.kind.as_str(), "toc" | "metadata" | "nv") {
                continue;
            }
            pairs.extend(arm32_raw::find_movw_movt_pairs(&seg.data, seg.load_addr));
            lits.extend(arm32_raw::find_pc_literal_loads(&seg.data, seg.load_addr));
            adrs.extend(arm32_raw::find_adr_sites(&seg.data, seg.load_addr));
        }
        let mut pairs_v = pairs;
        pairs_v.sort_by_key(|p| p.value);
        let mut lits_v = lits;
        lits_v.sort_by_key(|l| l.value);
        let mut adrs_v = adrs;
        adrs_v.sort_by_key(|a| a.target);
        (pairs_v, lits_v, adrs_v)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };

    let mut counts = vec![0usize; queries.len()];
    let mut samples: Vec<Vec<SampleHit>> = (0..queries.len()).map(|_| Vec::new()).collect();

    fn record_hit(
        queries: &[SearchQuery],
        counts: &mut [usize],
        samples: &mut [Vec<SampleHit>],
        pattern_index: usize,
        start_index: usize,
        seg: &RawSegment,
        max_hits_per_query: usize,
    ) {
        let query = &queries[pattern_index];
        let length = query.pattern.len();
        let match_at = seg.load_addr + start_index as u64;
        counts[pattern_index] += 1;
        let count = counts[pattern_index];
        let slot = &mut samples[pattern_index];
        if slot.len() < max_hits_per_query {
            slot.push(SampleHit {
                match_at,
                length,
                segment: seg.name.clone(),
            });
        } else {
            let r = mix64((count as u64) ^ ((pattern_index as u64 + 1) << 32));
            let j = (r % count as u64) as usize;
            if j < max_hits_per_query {
                slot[j] = SampleHit {
                    match_at,
                    length,
                    segment: seg.name.clone(),
                };
            }
        }
    }

    for seg in segments {
        if matches!(seg.kind.as_str(), "toc" | "metadata" | "nv") {
            continue;
        }
        let data = &seg.data;
        if let Some(automaton) = &string_automaton {
            let mut state = 0usize;
            for (index, &raw_byte) in data.iter().enumerate() {
                state = automaton.step(state, raw_byte);
                let outputs = &automaton.outputs[state];
                if outputs.is_empty() {
                    continue;
                }
                for &local_index in outputs {
                    let pattern_index = string_indices[local_index];
                    let length = queries[pattern_index].pattern.len();
                    if index + 1 < length {
                        continue;
                    }
                    let start_index = index + 1 - length;
                    record_hit(
                        queries,
                        &mut counts,
                        &mut samples,
                        pattern_index,
                        start_index,
                        seg,
                        max_hits_per_query,
                    );
                }
            }
        }
        if let Some(automaton) = &binary_automaton {
            let mut state = 0usize;
            for (index, &raw_byte) in data.iter().enumerate() {
                state = automaton.step(state, raw_byte);
                let outputs = &automaton.outputs[state];
                if outputs.is_empty() {
                    continue;
                }
                for &local_index in outputs {
                    let pattern_index = binary_indices[local_index];
                    let length = queries[pattern_index].pattern.len();
                    if index + 1 < length {
                        continue;
                    }
                    let start_index = index + 1 - length;
                    record_hit(
                        queries,
                        &mut counts,
                        &mut samples,
                        pattern_index,
                        start_index,
                        seg,
                        max_hits_per_query,
                    );
                }
            }
        }
    }

    let mut results: Vec<QueryResult> = Vec::new();
    let mut total_matches = 0usize;
    for (query_index, query) in queries.iter().enumerate() {
        let match_count = counts[query_index];
        if match_count == 0 {
            continue;
        }
        total_matches += match_count;
        let mut sample = std::mem::take(&mut samples[query_index]);
        sample.sort_by_key(|hit| hit.match_at);
        let mut matches: Vec<Value> = Vec::with_capacity(sample.len());
        for hit in sample {
            let refs = if matches!(arch, Architecture::ARM32) {
                data_refs_for_window(
                    hit.match_at,
                    hit.match_at + hit.length as u64,
                    &pairs_by_value,
                    &lits_by_value,
                    &adrs_by_value,
                )
            } else {
                Vec::new()
            };
            matches.push(json!({
                "match_at": format!("{:#x}", hit.match_at),
                "length": hit.length,
                "segment": hit.segment,
                "refs": refs,
            }));
        }
        results.push(QueryResult {
            id: query.id.clone(),
            kind: query.kind.clone(),
            pattern: query.display.clone(),
            match_count,
            matches,
        });
    }

    BatchSearchResult {
        queries: queries.len(),
        matched_queries: results.len(),
        results,
        total_matches,
        total_bytes,
        max_hits_per_query,
    }
}

fn data_refs_for_window(
    match_at: u64,
    match_end: u64,
    pairs: &[arm32_raw::MovwMovtPair],
    lits: &[arm32_raw::PcLiteralLoad],
    adrs: &[arm32_raw::AdrSite],
) -> Vec<Value> {
    let lo = match_at.saturating_sub(REF_WINDOW);
    let hi = match_end.saturating_add(REF_WINDOW);
    let mut refs: Vec<Value> = Vec::new();
    let start = pairs.partition_point(|p| (p.value as u64) < lo);
    for p in pairs[start..].iter().take_while(|p| (p.value as u64) <= hi) {
        refs.push(json!({
            "kind": "movw_movt",
            "addr": format!("{:#x}", p.addr),
            "rd": p.rd,
        }));
        if refs.len() >= 12 {
            return refs;
        }
    }
    let start = lits.partition_point(|l| (l.value as u64) < lo);
    for l in lits[start..].iter().take_while(|l| (l.value as u64) <= hi) {
        refs.push(json!({
            "kind": "ldr_lit",
            "addr": format!("{:#x}", l.addr),
            "rt": l.rt,
        }));
        if refs.len() >= 12 {
            return refs;
        }
    }
    let start = adrs.partition_point(|a| a.target < lo);
    for a in adrs[start..].iter().take_while(|a| a.target <= hi) {
        refs.push(json!({
            "kind": "adr",
            "addr": format!("{:#x}", a.addr),
            "rd": a.rd,
        }));
        if refs.len() >= 12 {
            return refs;
        }
    }
    refs
}

/// Serialize batch search results in `rsleigh.raw-search/v1` JSON. Only queries
/// with at least one match appear in `results`; `queries` and
/// `matched_queries` give the full coverage counts.
pub fn batch_search_json(result: &BatchSearchResult) -> Value {
    let results: Vec<Value> = result
        .results
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "kind": entry.kind,
                "pattern": entry.pattern,
                "match_count": entry.match_count,
                "matches": entry.matches,
            })
        })
        .collect();
    json!({
        "schema": "rsleigh.raw-search/v1",
        "queries": result.queries,
        "matched_queries": result.matched_queries,
        "total_bytes": result.total_bytes,
        "hits_total": result.total_matches,
        "max_hits_per_query": result.max_hits_per_query,
        "results": results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw_layout::RawSegment;

    fn seg(name: &str, load_addr: u64, data: Vec<u8>) -> RawSegment {
        RawSegment {
            name: name.to_string(),
            load_addr,
            kind: "code".to_string(),
            file_offset: 0,
            data,
        }
    }

    #[test]
    fn query_parser_handles_kinds_hex_and_deduplication() {
        let content = "\
# comment
plaintext
string\tid1\tSecret
binary\tid2\tdeadbeef
const\tid3\t0x1234
const\tid4\t0x1234
sha256\tid5\t0123456789abcdef
bad\tshort\t0x12
bad\thex\tzz
";
        let queries = parse_query_file(content);
        // Unknown kinds fall back to ASCII string queries; only known digest
        // kinds (`sha256`, `binary`, `const`, ...) trigger binary hex decoding.
        assert_eq!(queries.len(), 7, "{queries:?}");
        assert_eq!(queries[0].id, "q0");
        assert!(!queries[0].binary);
        assert_eq!(queries[1].kind, "string");
        assert_eq!(queries[2].pattern, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(queries[2].binary);
        // const 0x1234 encodes little-endian 32-bit; duplicate scalar query
        // is deduplicated by (kind, display).
        assert_eq!(queries.iter().filter(|q| q.kind == "const").count(), 1);
        assert_eq!(queries[3].pattern, 0x1234u32.to_le_bytes().to_vec());
        // 8-byte hex digest keeps as binary exact bytes.
        assert_eq!(queries[4].pattern.len(), 8);
        assert!(!queries[5].binary && !queries[6].binary);
    }

    #[test]
    fn batch_search_counts_matches_and_skips_metadata_segments() {
        let mut code = Vec::new();
        code.extend_from_slice(b"xxSECRETyysecretzzSECRET");
        let segments = vec![
            seg("code", 0x1000, code),
            RawSegment {
                name: "toc".to_string(),
                load_addr: 0x2000,
                kind: "toc".to_string(),
                file_offset: 0,
                data: b"SECRET".to_vec(),
            },
        ];
        let queries = vec![
            SearchQuery {
                id: "s1".to_string(),
                pattern: b"secret".to_vec(),
                kind: "string".to_string(),
                display: "secret".to_string(),
                binary: false,
            },
            SearchQuery {
                id: "b1".to_string(),
                pattern: 0x1234u16.to_le_bytes().to_vec(),
                kind: "const".to_string(),
                display: "0x1234".to_string(),
                binary: true,
            },
        ];
        let result = batch_search(Architecture::X86_64, &segments, &queries, 1);
        assert_eq!(result.queries, 2);
        assert_eq!(result.matched_queries, 1);
        assert_eq!(result.total_matches, 3, "case-insensitive string matches in code only");
        assert_eq!(result.results[0].match_count, 3);
        assert_eq!(result.results[0].matches.len(), 1, "reservoir cap honored");
        assert_eq!(result.total_bytes, segments.iter().map(|s| s.data.len()).sum::<usize>());
        let json = batch_search_json(&result);
        assert_eq!(json["schema"], "rsleigh.raw-search/v1");
        assert_eq!(json["hits_total"], 3);
        assert_eq!(json["results"][0]["id"], "s1");
    }

    #[test]
    fn batch_search_handles_empty_inputs_and_binary_exact_match() {
        let empty = batch_search(Architecture::X86_64, &[], &[], 4);
        assert_eq!(empty.queries, 0);
        assert_eq!(empty.total_bytes, 0);
        let segments = vec![seg("code", 0, vec![0x01, 0x02, 0x03, 0x04])];
        let queries = vec![SearchQuery {
            id: "b".to_string(),
            pattern: vec![0x02, 0x03],
            kind: "binary".to_string(),
            display: "0203".to_string(),
            binary: true,
        }];
        let result = batch_search(Architecture::X86_64, &segments, &queries, 4);
        assert_eq!(result.total_matches, 1);
        assert_eq!(result.results[0].matches[0]["match_at"], "0x1");
    }
}
