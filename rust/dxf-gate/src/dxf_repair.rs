//! Blazing-fast, deterministic, fail-closed DXF Symbol-Name Content Disarm & Reconstruction (CDR).
//!
//! Strictly repairs ONLY illegal symbol table names (HEADER/TABLES/BLOCKS/ENTITIES definitions
//! and references, including DIMENSION, BLOCK_RECORD, DIMSTYLE arrows, and XDATA 1001/1003)
//! with case-folded bijective collision-free renaming, CP932/UTF-8 char-boundary safety,
//! byte-for-byte preservation of all non-symbol bytes (geometry, coordinates, TEXT GC 1,
//! CRLF/LF), atomic temp-file replacement, hard-link/receipt alias refusal, and post-repair
//! fail-closed self-validation + duplicate-definition verification.

use crate::dxf_profile::{
    allows_leading_star, check_symbol_name_bytes, decode_symbol_bytes, encode_symbol_str,
    is_forbidden_symbol_char, is_r12_strict_symbol_rules, is_supported_symbol_codepage,
    resolve_symbol_codepage, validate_dxf_by_version_profile, SymbolCodepage,
};
use crate::strict_json::sha256_hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const RECEIPT_SCHEMA_VERSION: &str = "yr.dxf_repair_receipt/1";
const SYMBOL_TABLE_TYPES: [&str; 8] = [
    "LAYER", "LTYPE", "STYLE", "DIMSTYLE", "UCS", "VIEW", "VPORT", "APPID",
];

fn trim_ascii_bytes(b: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = b.len();
    while start < end && matches!(b[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(b[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    &b[start..end]
}

fn ascii_upper_lossy(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for &byte in b {
        if byte.is_ascii() {
            out.push((byte as char).to_ascii_uppercase());
        } else {
            out.push('\u{FFFD}');
        }
    }
    out
}

fn parse_strict_ascii_i32(b: &[u8]) -> Option<i32> {
    if b.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    if matches!(b[0], b'+' | b'-') {
        idx = 1;
    }
    if idx >= b.len() || !b[idx..].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse::<i32>().ok()
}

/// Split `raw` into `(start, end)` byte spans excluding `\r\n` or `\n` line terminators.
fn split_line_spans(raw: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::with_capacity(raw.len() / 8 + 16);
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\n' {
            let end = if i > start && raw[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            spans.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start < raw.len() {
        let mut end = raw.len();
        if end > start && raw[end - 1] == b'\r' {
            end -= 1;
        }
        spans.push((start, end));
    }
    spans
}

struct SymbolSpan {
    val_start: usize,
    val_end: usize,
    namespace: String,
    is_definition: bool,
}

fn collect_symbol_spans(raw: &[u8]) -> Vec<SymbolSpan> {
    let spans = split_line_spans(raw);
    let mut out: Vec<SymbolSpan> = Vec::new();
    let mut section_open = false;
    let mut current_section: Option<String> = None;
    let mut current_header_var: Option<String> = None;
    let mut table_open = false;
    let mut current_table_name: Option<String> = None;
    let mut current_record_type: Option<String> = None;
    let mut current_entity: Option<String> = None;

    let mut i = 0usize;
    while i + 1 < spans.len() {
        let (cs, ce) = spans[i];
        let (vs, ve) = spans[i + 1];
        i += 2;

        let code_b = trim_ascii_bytes(&raw[cs..ce]);
        let val_b = &raw[vs..ve];
        let Some(code) = parse_strict_ascii_i32(code_b) else {
            break;
        };
        let val_trim_upper = ascii_upper_lossy(trim_ascii_bytes(val_b));

        if code == 0 {
            if val_trim_upper == "EOF" {
                break;
            } else if val_trim_upper == "SECTION" {
                section_open = true;
                current_section = None;
                current_header_var = None;
                table_open = false;
                current_table_name = None;
                current_record_type = None;
                current_entity = None;
            } else if val_trim_upper == "ENDSEC" {
                section_open = false;
                current_section = None;
                current_header_var = None;
                table_open = false;
                current_table_name = None;
                current_record_type = None;
                current_entity = None;
            } else if current_section.as_deref() == Some("TABLES") {
                if val_trim_upper == "TABLE" {
                    table_open = true;
                    current_table_name = None;
                    current_record_type = None;
                } else if val_trim_upper == "ENDTAB" {
                    table_open = false;
                    current_table_name = None;
                    current_record_type = None;
                } else if table_open {
                    current_record_type = Some(val_trim_upper);
                }
            } else if matches!(current_section.as_deref(), Some("BLOCKS") | Some("ENTITIES") | Some("OBJECTS")) {
                current_entity = Some(val_trim_upper);
            }
        } else if code == 2 && section_open && current_section.is_none() {
            current_section = Some(val_trim_upper);
            current_entity = None;
            current_header_var = None;
        } else if current_section.as_deref() == Some("HEADER") {
            if code == 9 {
                current_header_var = Some(val_trim_upper);
            } else if current_header_var.as_deref() == Some("$CLAYER") && code == 8 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
            } else if current_header_var.as_deref() == Some("$CELTYPE") && code == 6 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
            } else if current_header_var.as_deref() == Some("$TEXTSTYLE") && code == 7 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "STYLE".to_string(), is_definition: false });
            } else if current_header_var.as_deref() == Some("$DIMSTYLE") && code == 2 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "DIMSTYLE".to_string(), is_definition: false });
            } else if matches!(
                current_header_var.as_deref(),
                Some("$DIMBLK") | Some("$DIMBLK1") | Some("$DIMBLK2") | Some("$DIMLDRBLK")
            ) && code == 1
                && !val_b.is_empty()
            {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
            } else if current_header_var.as_deref() == Some("$DIMTXSTY") && code == 7 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "STYLE".to_string(), is_definition: false });
            } else if matches!(
                current_header_var.as_deref(),
                Some("$DIMLTYPE") | Some("$DIMLTEX1") | Some("$DIMLTEX2")
            ) && code == 6
                && !val_b.is_empty()
            {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
            } else if matches!(
                current_header_var.as_deref(),
                Some("$UCSNAME")
                    | Some("$PUCSNAME")
                    | Some("$UCSBASE")
                    | Some("$UCSORTHOREF")
                    | Some("$PUCSBASE")
                    | Some("$PUCSORTHOREF")
            ) && code == 2
                && !val_b.is_empty()
            {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "UCS".to_string(), is_definition: false });
            }
        } else if current_section.as_deref() == Some("TABLES") {
            if code == 2 && table_open && current_table_name.is_none() {
                current_table_name = Some(val_trim_upper);
            } else if code == 2 && table_open {
                if let Some(ref rec_ty) = current_record_type {
                    if rec_ty == "BLOCK_RECORD" {
                        out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
                    } else if rec_ty == "STYLE" && val_b.is_empty() {
                        // F-02: AutoCAD legitimately allows empty STYLE record names for SHX shape files.
                    } else if SYMBOL_TABLE_TYPES.contains(&rec_ty.as_str()) {
                        out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: rec_ty.clone(), is_definition: true });
                    }
                }
            } else if code == 6 && table_open && current_record_type.as_deref() == Some("LAYER") {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
            } else if matches!(code, 5..=7)
                && table_open
                && current_record_type.as_deref() == Some("DIMSTYLE")
                && !val_b.is_empty()
            {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
            } else if code == 1001 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "APPID".to_string(), is_definition: false });
            } else if code == 1003 && !val_b.is_empty() {
                out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
            }
        } else if current_section.as_deref() == Some("BLOCKS") {
            match (code, current_entity.as_deref()) {
                (2, Some("BLOCK")) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: true });
                }
                (2, Some("INSERT")) | (2, Some("DIMENSION")) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
                }
                (3, Some("DIMENSION")) | (3, Some("LEADER")) | (3, Some("TOLERANCE")) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "DIMSTYLE".to_string(), is_definition: false });
                }
                (3, Some("BLOCK")) | (2, Some("ENDBLK")) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
                }
                (8, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                (6, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
                }
                (7, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "STYLE".to_string(), is_definition: false });
                }
                (1001, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "APPID".to_string(), is_definition: false });
                }
                (1003, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                _ => {}
            }
        } else if current_section.as_deref() == Some("ENTITIES") {
            match (code, current_entity.as_deref()) {
                (2, Some("INSERT")) | (2, Some("DIMENSION")) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "BLOCK".to_string(), is_definition: false });
                }
                (3, Some("DIMENSION")) | (3, Some("LEADER")) | (3, Some("TOLERANCE")) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "DIMSTYLE".to_string(), is_definition: false });
                }
                (8, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                (6, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
                }
                (7, Some(_)) => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "STYLE".to_string(), is_definition: false });
                }
                (1001, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "APPID".to_string(), is_definition: false });
                }
                (1003, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                _ => {}
            }
        } else if current_section.as_deref() == Some("OBJECTS") {
            match (code, current_entity.as_deref()) {
                (6, Some("MLINESTYLE")) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LTYPE".to_string(), is_definition: false });
                }
                (8, Some("LAYER_FILTER")) | (8, Some("LAYER_INDEX")) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                (1001, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "APPID".to_string(), is_definition: false });
                }
                (1003, Some(_)) if !val_b.is_empty() => {
                    out.push(SymbolSpan { val_start: vs, val_end: ve, namespace: "LAYER".to_string(), is_definition: false });
                }
                _ => {}
            }
        }
    }
    out
}

fn short_hash_6(namespace: &str, canonical_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b":");
    hasher.update(canonical_key.as_bytes());
    let digest = hasher.finalize();
    format!("{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2])
}

fn sanitize_symbol_str(namespace: &str, decoded: &str, r12_strict: bool) -> String {
    let mut out = String::with_capacity(decoded.len());
    let mut chars = decoded.chars();
    if allows_leading_star(namespace) {
        if let Some(first) = chars.next() {
            if first == '*' {
                out.push('*');
            } else if is_forbidden_symbol_char(first, r12_strict) {
                out.push('_');
            } else {
                out.push(first);
            }
        }
    }
    for ch in chars {
        if is_forbidden_symbol_char(ch, r12_strict) {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn truncate_to_encoded_bytes(s: &str, cp: SymbolCodepage, max_bytes: usize) -> String {
    let mut prefix = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let ch_str = ch.encode_utf8(&mut buf);
        let Ok(enc) = encode_symbol_str(ch_str, cp) else {
            break;
        };
        if used + enc.len() > max_bytes {
            break;
        }
        prefix.push(ch);
        used += enc.len();
    }
    prefix
}

/// F-06: Detect hard links on Windows via volume serial + file index.
#[cfg(windows)]
fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let (Ok(fa), Ok(fb)) = (fs::File::open(a), fs::File::open(b)) else {
        return false;
    };
    let mut ia: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let mut ib: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok_a = unsafe { GetFileInformationByHandle(fa.as_raw_handle() as _, &mut ia) };
    let ok_b = unsafe { GetFileInformationByHandle(fb.as_raw_handle() as _, &mut ib) };
    ok_a != 0
        && ok_b != 0
        && ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber
        && ia.nFileIndexHigh == ib.nFileIndexHigh
        && ia.nFileIndexLow == ib.nFileIndexLow
}

#[cfg(unix)]
fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

/// N-02: Normalize any path (even when it does not exist yet) by anchoring to cwd,
/// canonicalizing the nearest existing ancestor, and resolving `.` / `..` segments.
fn normalize_path_for_compare(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut prefix_or_root = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pr) => prefix_or_root.push(pr.as_os_str()),
            Component::RootDir => prefix_or_root.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
        }
    }
    let mut resolved = prefix_or_root;
    for s in &stack {
        resolved.push(s);
    }
    // Canonicalize nearest existing ancestor
    let mut cur = resolved.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return resolved,
        }
    }
}

fn paths_refer_to_same_location(a: &Path, b: &Path) -> bool {
    if a == b || same_file_identity(a, b) {
        return true;
    }
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    #[cfg(windows)]
    {
        na.to_string_lossy().eq_ignore_ascii_case(&nb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        na == nb
    }
}

/// F-06: Atomic write via temp file in destination directory + atomic replace.
fn write_bytes_atomically(dst: &Path, data: &[u8]) -> Result<(), String> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {}", e))?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".yr_dxf_tmp_{}_{}_{}",
        std::process::id(),
        nanos,
        dst.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("out.dxf")
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = fs::File::create(&tmp_path).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()
    });
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("temp write failed: {}", e));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING};
        let src_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic MoveFileExW failed: {}", err));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        if let Err(e) = fs::rename(&tmp_path, dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic rename failed: {}", e));
        }
        Ok(())
    }
}

fn validation_exit_code(res: &crate::dxf_profile::DxfValidationResult) -> i32 {
    let all_ok = res.reasons.is_empty()
        && res
            .checks
            .iter()
            .all(|c| c.get("passed").and_then(|v| v.as_bool()) == Some(true));
    if all_ok {
        0
    } else if res.out_of_scope {
        11
    } else {
        10
    }
}

/// N-03 & N-04: Post-repair duplicate-definition AND referential-integrity verification.
/// Exempts repeated `*ACTIVE` VPORT records (legitimate AutoCAD tiled viewports).
fn check_post_repair_integrity(
    raw: &[u8],
    sym_cp: SymbolCodepage,
    renamed_originals: &HashSet<(String, String)>,
    renamed_targets: &HashSet<(String, String)>,
) -> Result<(), String> {
    let spans = collect_symbol_spans(raw);
    let mut defs: HashMap<String, HashSet<String>> = HashMap::new();
    let mut refs: Vec<(String, String)> = Vec::new();

    for sp in &spans {
        let val_b = &raw[sp.val_start..sp.val_end];
        let dec = decode_symbol_bytes(val_b, sym_cp)
            .map_err(|e| format!("post-check decode failed: {}", e))?;
        let key = dec.to_ascii_uppercase();
        if renamed_originals.contains(&(sp.namespace.clone(), key.clone())) {
            return Err(format!(
                "dangling original invalid {} symbol '{}' remained after repair",
                sp.namespace, dec
            ));
        }
        if sp.is_definition {
            // N-04: AutoCAD tiled viewports legitimately have multiple *Active VPORT records
            if sp.namespace == "VPORT" && key == "*ACTIVE" {
                defs.entry(sp.namespace.clone()).or_default().insert(key);
                continue;
            }
            if !defs.entry(sp.namespace.clone()).or_default().insert(key) {
                return Err(format!(
                    "duplicate {} definition '{}' after repair",
                    sp.namespace, dec
                ));
            }
        } else {
            refs.push((sp.namespace.clone(), key));
        }
    }

    // N-03: Verify every renamed target referenced in the file has a matching definition
    // if that namespace has definitions in this DXF (exempting built-in AutoCAD sentinels).
    for (ns, rkey) in &refs {
        let is_builtin = (ns == "LTYPE" && (rkey == "BYLAYER" || rkey == "BYBLOCK"))
            || (ns == "LAYER" && rkey == "0")
            || (ns == "STYLE" && rkey == "STANDARD");
        if is_builtin {
            continue;
        }
        if renamed_targets.contains(&(ns.clone(), rkey.clone())) {
            if let Some(ns_defs) = defs.get(ns) {
                if !ns_defs.contains(rkey) {
                    return Err(format!(
                        "dangling repaired {} reference '{}' without matching definition",
                        ns, rkey
                    ));
                }
            }
        }
    }
    Ok(())
}

/// WP-FINAL-03 (TC-SIEVE-NEW-01): Reject hostile output/receipt paths (traversal, UNC incl. mixed-separator prefixes,
/// NT device namespace, Windows drive-relative) with Exit 13 SECURITY_VIOLATION.
fn detect_hostile_path(p: &Path) -> Option<&'static str> {
    use std::path::Component;
    let s = p.to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") || s.starts_with(r"\??\") {
        return Some("NT/device namespace path prohibited");
    }
    if s.starts_with(r"\\") || s.starts_with("//") || s.starts_with(r"\/") || s.starts_with(r"/\") {
        return Some("UNC or mixed-separator network path prohibited");
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || (bytes[2] != b'\\' && bytes[2] != b'/'))
    {
        return Some("Windows drive-relative path prohibited");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Some("Parent directory traversal ('..') prohibited");
        }
        // Win32 strips trailing dots/spaces and treats ':' as a stream separator, so such
        // names can silently alias another output file.
        #[cfg(windows)]
        if let Component::Normal(name) = comp {
            let n = name.to_string_lossy();
            if n.ends_with('.') || n.ends_with(' ') || n.contains(':') {
                return Some("Ambiguous Windows file name (trailing dot/space or ':') prohibited");
            }
        }
    }
    None
}

/// WP-FINAL-03 (TC-SIEVE-NEW-05): Enforce yr.binding/1 non-authority invariants on every JSON receipt.
fn with_binding_invariants(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("authority_effect".to_string(), json!("NONE"));
        obj.insert("canonical_effect".to_string(), json!("NONE"));
        obj.insert("human_gate".to_string(), json!("NOT_EXECUTED"));
        obj.insert("external_effect_allowed".to_string(), json!(false));
    }
    v
}

fn write_receipt_checked(receipt_path: Option<&Path>, rec: &Value) -> Result<(), String> {
    if let Some(rp) = receipt_path {
        let bound = with_binding_invariants(rec.clone());
        let text = serde_json::to_string_pretty(&bound)
            .map_err(|e| format!("receipt serialize failed: {}", e))?;
        write_bytes_atomically(rp, format!("{}\n", text).as_bytes())?;
    }
    Ok(())
}

pub fn repair_single_file(
    input_path: &Path,
    out_path: &Path,
    receipt_path: Option<&Path>,
) -> (i32, Value) {
    let t0 = Instant::now();

    // WP-FINAL-03: Hostile path security gate (Exit 13 takes precedence over Exit 10)
    if let Some(why) = detect_hostile_path(out_path)
        .or_else(|| receipt_path.and_then(detect_hostile_path))
    {
        let rec = with_binding_invariants(json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "verdict": "SECURITY_VIOLATION",
            "status": "SECURITY_VIOLATION",
            "exit_code": 13,
            "reason": format!("Security violation: {}", why),
            "input_sha256": Value::Null,
            "output_sha256": Value::Null,
            "profile": Value::Null,
            "resolved_codepage": Value::Null,
            "pre_check_exit_code": 13,
            "post_check_exit_code": Value::Null,
            "repaired_symbol_count": 0,
            "rewritten_occurrence_count": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": []
        }));
        return (13, rec);
    }

    // F-05 & F-06: Reject ALL path aliasing (including hard links and receipt_path collisions)
    if paths_refer_to_same_location(input_path, out_path) {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "REFUSED",
            "reason": "In-place repair is prohibited: input and output paths (or hard links) must differ",
            "input_sha256": Value::Null,
            "output_sha256": Value::Null,
            "profile": Value::Null,
            "resolved_codepage": Value::Null,
            "pre_check_exit_code": 10,
            "post_check_exit_code": Value::Null,
            "repaired_symbol_count": 0,
            "rewritten_occurrence_count": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": []
        });
        if let Some(rp) = receipt_path {
            if !paths_refer_to_same_location(input_path, rp)
                && !paths_refer_to_same_location(out_path, rp)
            {
                let _ = write_receipt_checked(Some(rp), &rec);
            }
        }
        return (10, rec);
    }

    if let Some(rp) = receipt_path {
        if paths_refer_to_same_location(input_path, rp)
            || paths_refer_to_same_location(out_path, rp)
        {
            let rec = json!({
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "authority_effect": "NONE",
                "status": "REFUSED",
                "reason": "Receipt path aliasing prohibited: receipt path must differ from input and output paths",
                "input_sha256": Value::Null,
                "output_sha256": Value::Null,
                "profile": Value::Null,
                "resolved_codepage": Value::Null,
                "pre_check_exit_code": 10,
                "post_check_exit_code": Value::Null,
                "repaired_symbol_count": 0,
                "rewritten_occurrence_count": 0,
                "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                "rename_map": []
            });
            return (10, rec);
        }
    }

    let raw = match fs::read(input_path) {
        Ok(b) => b,
        Err(e) => {
            let rec = json!({
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "authority_effect": "NONE",
                "status": "ERROR",
                "reason": format!("Failed to read input DXF: {}", e),
                "input_sha256": Value::Null,
                "output_sha256": Value::Null,
                "profile": Value::Null,
                "resolved_codepage": Value::Null,
                "pre_check_exit_code": 12,
                "post_check_exit_code": Value::Null,
                "repaired_symbol_count": 0,
                "rewritten_occurrence_count": 0,
                "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                "rename_map": []
            });
            let _ = write_receipt_checked(receipt_path, &rec);
            return (12, rec);
        }
    };

    let input_sha = sha256_hex(&raw);
    let pre = validate_dxf_by_version_profile(&raw);
    let pre_rc = validation_exit_code(&pre);
    let sym_cp = resolve_symbol_codepage(&pre.profile_id, pre.dwgcodepage.as_deref());
    let r12_strict = is_r12_strict_symbol_rules(&pre.profile_id, pre.acadver.as_deref());

    // F-04: Refuse repair for unsupported codepages (e.g., ANSI_936, ANSI_949, ANSI_950, ANSI_1251)
    if !is_supported_symbol_codepage(&pre.profile_id, pre.dwgcodepage.as_deref()) {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "REFUSED_UNSUPPORTED_CODEPAGE",
            "reason": format!(
                "Refused: unsupported $DWGCODEPAGE={:?} under profile {} (explicitly supported: CP932/ANSI_932, ANSI_1252, UTF-8)",
                pre.dwgcodepage, pre.profile_id
            ),
            "input_sha256": input_sha,
            "output_sha256": Value::Null,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": Value::Null,
            "repaired_symbol_count": 0,
            "rewritten_occurrence_count": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": []
        });
        let _ = write_receipt_checked(receipt_path, &rec);
        return (10, rec);
    }

    // Strict non-repairable refusal boundary: ONLY symbol-name defects may be repaired.
    let profile_repairable = matches!(
        pre.profile_id.as_str(),
        "DXF-P0-LEGACY-ASCII" | "DXF-P1-CODEPAGE" | "DXF-P2-UTF8"
    );
    let non_symbol_failures: Vec<String> = pre
        .checks
        .iter()
        .filter(|c| {
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let passed = c.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
            name != "dxf_valid_symbol_names" && !passed
        })
        .map(|c| {
            c.get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string()
        })
        .collect();

    if !profile_repairable || !non_symbol_failures.is_empty() {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "REFUSED_NON_REPAIRABLE",
            "reason": format!(
                "Refused: non-repairable DXF defect(s) present (profile={}, failed_checks={:?})",
                pre.profile_id, non_symbol_failures
            ),
            "non_repairable_checks": non_symbol_failures,
            "pre_reasons": pre.reasons,
            "input_sha256": input_sha,
            "output_sha256": Value::Null,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": Value::Null,
            "repaired_symbol_count": 0,
            "rewritten_occurrence_count": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": []
        });
        let _ = write_receipt_checked(receipt_path, &rec);
        return (10, rec);
    }

    // Pass 1: Collect symbol spans and decode strictly in resolved codepage.
    // F-03: Key invalid symbols case-insensitively per namespace (namespace, decoded.to_ascii_uppercase())
    // F-02: Track empty references separately from definitions so default mapping NEVER applies to table definitions.
    let spans = collect_symbol_spans(&raw);
    let mut used_targets: HashMap<String, HashSet<String>> = HashMap::new();
    let mut invalid_non_empty: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut invalid_empty_def_namespaces: HashSet<String> = HashSet::new();
    let mut invalid_empty_ref_namespaces: HashSet<String> = HashSet::new();

    for sp in &spans {
        let val_b = &raw[sp.val_start..sp.val_end];
        let decoded = match decode_symbol_bytes(val_b, sym_cp) {
            Ok(s) => s,
            Err(e) => {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "status": "REFUSED_UNDECODABLE_SYMBOL",
                    "reason": format!(
                        "Refused: undecodable {} bytes in {} symbol ({})",
                        sym_cp.as_str(), sp.namespace, e
                    ),
                    "input_sha256": input_sha,
                    "output_sha256": Value::Null,
                    "profile": pre.profile_id,
                    "resolved_codepage": sym_cp.as_str(),
                    "pre_check_exit_code": pre_rc,
                    "post_check_exit_code": Value::Null,
                    "repaired_symbol_count": 0,
                    "rewritten_occurrence_count": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "rename_map": []
                });
                let _ = write_receipt_checked(receipt_path, &rec);
                return (10, rec);
            }
        };

        if check_symbol_name_bytes(&sp.namespace, val_b, sym_cp, r12_strict).is_ok() {
            used_targets
                .entry(sp.namespace.clone())
                .or_default()
                .insert(decoded.to_ascii_uppercase());
        } else if val_b.is_empty() {
            if sp.is_definition {
                invalid_empty_def_namespaces.insert(sp.namespace.clone());
            } else {
                invalid_empty_ref_namespaces.insert(sp.namespace.clone());
            }
        } else {
            let folded = decoded.to_ascii_uppercase();
            invalid_non_empty
                .entry((sp.namespace.clone(), folded))
                .or_insert(decoded);
        }
    }

    // F-02: Refuse empty table/block definitions (fail-closed; never fabricate or collide on definitions)
    if !invalid_empty_def_namespaces.is_empty() {
        let mut ns_list: Vec<String> = invalid_empty_def_namespaces.into_iter().collect();
        ns_list.sort();
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "REFUSED_EMPTY_DEFINITION",
            "reason": format!(
                "Refused: empty symbol definition in namespace(s) {:?} cannot be safely default-mapped",
                ns_list
            ),
            "input_sha256": input_sha,
            "output_sha256": Value::Null,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": Value::Null,
            "repaired_symbol_count": 0,
            "rewritten_occurrence_count": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": []
        });
        let _ = write_receipt_checked(receipt_path, &rec);
        return (10, rec);
    }

    // Build deterministic case-folded bijective rename map: (namespace, folded_name) -> target_bytes
    let mut rename_lookup: HashMap<(String, String), Vec<u8>> = HashMap::new();
    let mut empty_ref_lookup: HashMap<String, Vec<u8>> = HashMap::new();
    let mut rename_map_json: Vec<Value> = Vec::new();

    // Handle empty references (LTYPE -> BYLAYER, LAYER -> 0, STYLE -> STANDARD); refuse empty BLOCK/DIMSTYLE refs
    let mut sorted_empty_refs: Vec<String> = invalid_empty_ref_namespaces.into_iter().collect();
    sorted_empty_refs.sort();
    for ns in sorted_empty_refs {
        let default_ref = match ns.as_str() {
            "LTYPE" => "BYLAYER",
            "LAYER" => "0",
            "STYLE" => "STANDARD",
            _ => {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "status": "REFUSED_EMPTY_REFERENCE",
                    "reason": format!("Refused: empty {} reference has no built-in AutoCAD default", ns),
                    "input_sha256": input_sha,
                    "output_sha256": Value::Null,
                    "profile": pre.profile_id,
                    "resolved_codepage": sym_cp.as_str(),
                    "pre_check_exit_code": pre_rc,
                    "post_check_exit_code": Value::Null,
                    "repaired_symbol_count": 0,
                    "rewritten_occurrence_count": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "rename_map": []
                });
                let _ = write_receipt_checked(receipt_path, &rec);
                return (10, rec);
            }
        };
        empty_ref_lookup.insert(ns.clone(), default_ref.as_bytes().to_vec());
        rename_map_json.push(json!({
            "namespace": ns,
            "original_name": "",
            "repaired_name": default_ref,
        }));
    }

    for ((ns, folded), orig_decoded) in &invalid_non_empty {
        let sanitized = sanitize_symbol_str(ns, orig_decoded, r12_strict);
        let h6 = short_hash_6(ns, folded);
        let ns_used = used_targets.entry(ns.clone()).or_default();

        let sanitized_enc = match encode_symbol_str(&sanitized, sym_cp) {
            Ok(b) => b,
            Err(_) => {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "status": "REFUSED_ENCODE_ERROR",
                    "reason": format!("Refused: failed to re-encode sanitized {} symbol", ns),
                    "input_sha256": input_sha,
                    "output_sha256": Value::Null,
                    "profile": pre.profile_id,
                    "resolved_codepage": sym_cp.as_str(),
                    "pre_check_exit_code": pre_rc,
                    "post_check_exit_code": Value::Null,
                    "repaired_symbol_count": 0,
                    "rewritten_occurrence_count": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "rename_map": []
                });
                let _ = write_receipt_checked(receipt_path, &rec);
                return (10, rec);
            }
        };

        let too_long = if r12_strict {
            sanitized_enc.len() > 31
        } else {
            sanitized.chars().count() > 255
        };
        let collides = ns_used.contains(&sanitized.to_ascii_uppercase());

        let target_str = if !too_long && !collides {
            sanitized
        } else {
            let mut chosen = String::new();
            for counter in 0u32..10000 {
                let suffix = if counter == 0 {
                    format!("_h{}", h6)
                } else {
                    format!("_h{}_{}", h6, counter)
                };
                let cand = if r12_strict {
                    let max_prefix = 31usize.saturating_sub(suffix.len());
                    let pfx = truncate_to_encoded_bytes(&sanitized, sym_cp, max_prefix);
                    format!("{}{}", pfx, suffix)
                } else {
                    let max_prefix = 255usize.saturating_sub(suffix.len());
                    let pfx: String = sanitized.chars().take(max_prefix).collect();
                    format!("{}{}", pfx, suffix)
                };
                if !ns_used.contains(&cand.to_ascii_uppercase()) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };

        let target_bytes = match encode_symbol_str(&target_str, sym_cp) {
            Ok(b) if check_symbol_name_bytes(ns, &b, sym_cp, r12_strict).is_ok() => b,
            _ => {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "status": "REFUSED_INTERNAL_INVARIANT",
                    "reason": format!("Refused: generated candidate failed validation for {}", ns),
                    "input_sha256": input_sha,
                    "output_sha256": Value::Null,
                    "profile": pre.profile_id,
                    "resolved_codepage": sym_cp.as_str(),
                    "pre_check_exit_code": pre_rc,
                    "post_check_exit_code": Value::Null,
                    "repaired_symbol_count": 0,
                    "rewritten_occurrence_count": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "rename_map": []
                });
                let _ = write_receipt_checked(receipt_path, &rec);
                return (10, rec);
            }
        };

        ns_used.insert(target_str.to_ascii_uppercase());
        rename_lookup.insert((ns.clone(), folded.clone()), target_bytes);
        rename_map_json.push(json!({
            "namespace": ns,
            "original_name": orig_decoded,
            "repaired_name": target_str,
        }));
    }

    // Pass 2: Fast single-allocation byte-slice assembly (untouched bytes copied verbatim)
    let mut out_buf: Vec<u8> = Vec::with_capacity(raw.len() + 256);
    let mut cursor = 0usize;
    let mut rewritten_occurrence_count = 0usize;

    for sp in &spans {
        let orig_b = &raw[sp.val_start..sp.val_end];
        if orig_b.is_empty() && !sp.is_definition {
            if let Some(target_b) = empty_ref_lookup.get(&sp.namespace) {
                out_buf.extend_from_slice(&raw[cursor..sp.val_start]);
                out_buf.extend_from_slice(target_b);
                cursor = sp.val_end;
                rewritten_occurrence_count += 1;
            }
        } else if let Ok(dec) = decode_symbol_bytes(orig_b, sym_cp) {
            let folded = dec.to_ascii_uppercase();
            if let Some(target_b) = rename_lookup.get(&(sp.namespace.clone(), folded)) {
                out_buf.extend_from_slice(&raw[cursor..sp.val_start]);
                out_buf.extend_from_slice(target_b);
                cursor = sp.val_end;
                rewritten_occurrence_count += 1;
            }
        }
    }
    out_buf.extend_from_slice(&raw[cursor..]);

    // Step 8: Post-repair fail-closed self-check + duplicate-definition & referential-integrity check
    // F-06: Never delete any pre-existing file at out_path on failure.
    let post = validate_dxf_by_version_profile(&out_buf);
    let post_rc = validation_exit_code(&post);
    let renamed_originals: HashSet<(String, String)> = rename_lookup.keys().cloned().collect();
    let renamed_targets: HashSet<(String, String)> = rename_map_json
        .iter()
        .filter_map(|v| {
            let ns = v.get("namespace")?.as_str()?.to_string();
            let rn = v.get("repaired_name")?.as_str()?.to_ascii_uppercase();
            Some((ns, rn))
        })
        .collect();
    let integrity_check =
        check_post_repair_integrity(&out_buf, sym_cp, &renamed_originals, &renamed_targets);
    if post_rc != 0 || integrity_check.is_err() {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "FAILED_POST_CHECK",
            "reason": format!(
                "Fail-closed: post-repair validation failed (exit={}, integrity={:?}): {:?}",
                post_rc, integrity_check, post.reasons
            ),
            "input_sha256": input_sha,
            "output_sha256": Value::Null,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": if post_rc != 0 { post_rc } else { 10 },
            "repaired_symbol_count": rename_map_json.len(),
            "rewritten_occurrence_count": rewritten_occurrence_count,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": rename_map_json
        });
        let _ = write_receipt_checked(receipt_path, &rec);
        return (10, rec);
    }

    if let Err(e) = write_bytes_atomically(out_path, &out_buf) {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "ERROR",
            "reason": format!("Failed to atomically write repaired DXF: {}", e),
            "input_sha256": input_sha,
            "output_sha256": Value::Null,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": post_rc,
            "repaired_symbol_count": rename_map_json.len(),
            "rewritten_occurrence_count": rewritten_occurrence_count,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "rename_map": rename_map_json
        });
        let _ = write_receipt_checked(receipt_path, &rec);
        return (12, rec);
    }

    let output_sha = sha256_hex(&out_buf);
    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let rec = json!({
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "authority_effect": "NONE",
        "status": if rename_map_json.is_empty() { "UNCHANGED_CLEAN" } else { "REPAIRED" },
        "input_sha256": input_sha,
        "output_sha256": output_sha,
        "profile": pre.profile_id,
        "resolved_codepage": sym_cp.as_str(),
        "pre_check_exit_code": pre_rc,
        "post_check_exit_code": post_rc,
        "repaired_symbol_count": rename_map_json.len(),
        "rewritten_occurrence_count": rewritten_occurrence_count,
        "elapsed_ms": elapsed_ms,
        "rename_map": rename_map_json
    });
    // The output now exists, so identity comparison also catches aliases that string
    // comparison misses (e.g. non-ASCII case folding on NTFS).
    if let Some(rp) = receipt_path {
        if paths_refer_to_same_location(input_path, rp)
            || paths_refer_to_same_location(out_path, rp)
        {
            let mut refused = rec.clone();
            if let Some(obj) = refused.as_object_mut() {
                obj.insert("status".to_string(), json!("REFUSED"));
                obj.insert(
                    "reason".to_string(),
                    json!("Receipt path aliases the input or output file: receipt not written"),
                );
            }
            return (10, refused);
        }
    }
    if let Err(e) = write_receipt_checked(receipt_path, &rec) {
        let err_rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "status": "ERROR",
            "reason": format!("Failed to write receipt: {}", e),
            "input_sha256": input_sha,
            "output_sha256": output_sha,
            "profile": pre.profile_id,
            "resolved_codepage": sym_cp.as_str(),
            "pre_check_exit_code": pre_rc,
            "post_check_exit_code": post_rc,
            "repaired_symbol_count": rename_map_json.len(),
            "rewritten_occurrence_count": rewritten_occurrence_count,
            "elapsed_ms": elapsed_ms,
            "rename_map": rename_map_json
        });
        return (12, err_rec);
    }
    (0, rec)
}

pub fn run_repair_cli(
    input_path: &Path,
    out_path: &Path,
    receipt_path: Option<&Path>,
) -> i32 {
    let (rc, rec) = repair_single_file(input_path, out_path, receipt_path);
    let mut bound = with_binding_invariants(rec);
    if let Some(obj) = bound.as_object_mut() {
        obj.insert("exit_code".to_string(), json!(rc));
    }
    println!("{}", serde_json::to_string_pretty(&bound).unwrap_or_default());
    rc
}

/// Print a batch record with the non-authority invariants and return its exit code.
fn emit_batch(rec: Value, rc: i32) -> i32 {
    let mut bound = with_binding_invariants(rec);
    if let Some(obj) = bound.as_object_mut() {
        obj.insert("exit_code".to_string(), json!(rc));
    }
    println!("{}", serde_json::to_string_pretty(&bound).unwrap_or_default());
    rc
}

pub fn run_repair_batch_cli(
    input_dir: &Path,
    out_dir: &Path,
    receipt_path: Option<&Path>,
) -> i32 {
    let t0 = Instant::now();
    // WP-FINAL-03: Hostile path security gate (Exit 13 takes precedence over Exit 10)
    if let Some(why) = detect_hostile_path(out_dir)
        .or_else(|| receipt_path.and_then(detect_hostile_path))
    {
        let rec = with_binding_invariants(json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "mode": "repair_batch",
            "verdict": "SECURITY_VIOLATION",
            "status": "SECURITY_VIOLATION",
            "exit_code": 13,
            "reason": format!("Security violation: {}", why),
            "total_files": 0,
            "repaired_files": 0,
            "failed_files": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "files": []
        }));
        return emit_batch(rec, 13);
    }

    // N-01: Early-exit refusal/error branches NEVER write a receipt before alias safety is verified.
    if paths_refer_to_same_location(input_dir, out_dir) {
        let rec = with_binding_invariants(json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "mode": "repair_batch",
            "status": "REFUSED",
            "reason": "In-place batch repair is prohibited: input_dir and out_dir must differ",
            "total_files": 0,
            "repaired_files": 0,
            "failed_files": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "files": []
        }));
        return emit_batch(rec, 10);
    }

    let entries = match fs::read_dir(input_dir) {
        Ok(rd) => rd,
        Err(e) => {
            let rec = json!({
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "authority_effect": "NONE",
                "mode": "repair_batch",
                "status": "ERROR",
                "reason": format!("Failed to read input_dir: {}", e),
                "total_files": 0,
                "repaired_files": 0,
                "failed_files": 0,
                "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                "files": []
            });
            return emit_batch(rec, 12);
        }
    };

    if let Err(e) = fs::create_dir_all(out_dir) {
        let rec = json!({
            "schema_version": RECEIPT_SCHEMA_VERSION,
            "authority_effect": "NONE",
            "mode": "repair_batch",
            "status": "ERROR",
            "reason": format!("Failed to create out_dir: {}", e),
            "total_files": 0,
            "repaired_files": 0,
            "failed_files": 0,
            "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            "files": []
        });
        return emit_batch(rec, 12);
    }

    let mut dxf_files: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        match entry_res {
            Ok(e) => {
                let p = e.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .map(|s| s.eq_ignore_ascii_case("dxf"))
                        .unwrap_or(false)
                {
                    dxf_files.push(p);
                }
            }
            Err(e) => {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "mode": "repair_batch",
                    "status": "ERROR",
                    "reason": format!("Failed to enumerate input_dir entry: {}", e),
                    "total_files": 0,
                    "repaired_files": 0,
                    "failed_files": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "files": []
                });
                return emit_batch(rec, 12);
            }
        }
    }
    dxf_files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    // F-05: Ensure batch receipt does not alias any input or output DXF file
    if let Some(rp) = receipt_path {
        for in_file in &dxf_files {
            let out_file = out_dir.join(in_file.file_name().unwrap_or_default());
            if paths_refer_to_same_location(in_file, rp)
                || paths_refer_to_same_location(&out_file, rp)
            {
                let rec = json!({
                    "schema_version": RECEIPT_SCHEMA_VERSION,
                    "authority_effect": "NONE",
                    "mode": "repair_batch",
                    "status": "REFUSED",
                    "reason": "Batch receipt path aliases an input or output DXF file",
                    "total_files": dxf_files.len(),
                    "repaired_files": 0,
                    "failed_files": 0,
                    "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    "files": []
                });
                return emit_batch(rec, 10);
            }
        }
    }

    let mut file_results: Vec<Value> = Vec::with_capacity(dxf_files.len());
    let mut repaired_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut failed_files = 0usize;
    let mut total_repaired_symbols = 0u64;
    let mut total_rewritten_occurrences = 0u64;

    for in_file in &dxf_files {
        let fname = in_file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let out_file = out_dir.join(&fname);
        let (rc, mut rec) = repair_single_file(in_file, &out_file, None);
        if let Some(obj) = rec.as_object_mut() {
            obj.insert("file".to_string(), json!(fname));
            obj.insert("exit_code".to_string(), json!(rc));
        }
        if rc == 0 {
            let sym_cnt = rec
                .get("repaired_symbol_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let occ_cnt = rec
                .get("rewritten_occurrence_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            total_repaired_symbols += sym_cnt;
            total_rewritten_occurrences += occ_cnt;
            if sym_cnt > 0 {
                repaired_files += 1;
            } else {
                unchanged_files += 1;
            }
        } else {
            failed_files += 1;
        }
        file_results.push(with_binding_invariants(rec));
    }

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let batch_rc = if failed_files == 0 { 0 } else { 10 };
    let batch_rec = json!({
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "authority_effect": "NONE",
        "mode": "repair_batch",
        "status": if failed_files == 0 { "OK" } else { "PARTIAL_OR_REFUSED" },
        "total_files": dxf_files.len(),
        "repaired_files": repaired_files,
        "unchanged_files": unchanged_files,
        "failed_files": failed_files,
        "total_repaired_symbols": total_repaired_symbols,
        "total_rewritten_occurrences": total_rewritten_occurrences,
        "elapsed_ms": elapsed_ms,
        "files": file_results
    });
    if let Some(rp) = receipt_path {
        let aliased = dxf_files.iter().any(|in_file| {
            let out_file = out_dir.join(in_file.file_name().unwrap_or_default());
            paths_refer_to_same_location(in_file, rp)
                || paths_refer_to_same_location(&out_file, rp)
        });
        if aliased {
            let mut refused = batch_rec;
            if let Some(obj) = refused.as_object_mut() {
                obj.insert("status".to_string(), json!("REFUSED"));
                obj.insert(
                    "reason".to_string(),
                    json!("Batch receipt path aliases an input or output DXF file: receipt not written"),
                );
            }
            return emit_batch(refused, 10);
        }
    }
    let mut final_rec = batch_rec;
    if let Some(obj) = final_rec.as_object_mut() {
        obj.insert("exit_code".to_string(), json!(batch_rc));
    }
    if let Err(e) = write_receipt_checked(receipt_path, &final_rec) {
        eprintln!("Failed to write batch receipt: {}", e);
        if let Some(obj) = final_rec.as_object_mut() {
            obj.insert("status".to_string(), json!("ERROR"));
            obj.insert("reason".to_string(), json!(format!("Failed to write receipt: {}", e)));
        }
        return emit_batch(final_rec, 12);
    }
    emit_batch(final_rec, batch_rc)
}
