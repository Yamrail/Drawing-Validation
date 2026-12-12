//! `dxf-gate cad-quarantine`: Gate 1 deterministic quarantine for JWW / SFC / P21 (stage 1).
//! Python twin: `python/cad_quarantine.py`. The two must emit identical receipts (apart from
//! `time_anchor`); see `tests/test_cad_quarantine.py`. Scope and rules: `docs/CAD_QUARANTINE.md`.

use crate::dxf_profile::{decode_symbol_bytes, validate_cp932_bytes, SymbolCodepage};
use crate::pathguard::{hostile_reason, paths_alias, read_capped, write_atomic, MAX_INPUT_BYTES};
use crate::strict_json::sha256_hex;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;

const SCHEMA: &str = "yamrail.geom_precheck.v1";
const MAX_WITHHELD_LISTED: usize = 10000;
const JWW_SUPPORTED_VERSION: u32 = 700;

struct Hold {
    reason: &'static str,
    off: usize,
}

fn hold<T>(reason: &'static str, off: usize) -> Result<T, Hold> {
    Err(Hold { reason, off })
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn need(&self, n: usize) -> Result<(), Hold> {
        match self.p.checked_add(n) {
            Some(e) if e <= self.d.len() => Ok(()),
            _ => hold("truncated", self.p),
        }
    }
    fn skip(&mut self, n: usize) -> Result<(), Hold> {
        self.need(n)?;
        self.p += n;
        Ok(())
    }
    fn u8(&mut self) -> Result<u8, Hold> {
        self.need(1)?;
        let v = self.d[self.p];
        self.p += 1;
        Ok(v)
    }
    fn wd(&mut self) -> Result<u16, Hold> {
        self.need(2)?;
        let v = u16::from_le_bytes([self.d[self.p], self.d[self.p + 1]]);
        self.p += 2;
        Ok(v)
    }
    fn dw(&mut self) -> Result<u32, Hold> {
        self.need(4)?;
        let v = u32::from_le_bytes([self.d[self.p], self.d[self.p + 1], self.d[self.p + 2], self.d[self.p + 3]]);
        self.p += 4;
        Ok(v)
    }
    fn cstring(&mut self) -> Result<Vec<u8>, Hold> {
        let o = self.p;
        let mut n = self.u8()? as usize;
        if n == 0xFF {
            n = self.wd()? as usize;
        }
        match self.p.checked_add(n) {
            Some(e) if e <= self.d.len() => {
                let b = self.d[self.p..e].to_vec();
                self.p = e;
                Ok(b)
            }
            _ => hold("cstring_len_exceeds", o),
        }
    }
}

struct Group {
    state: u32,
    prot: u32,
    lay: [(u32, u32); 16],
}

fn parse_header(r: &mut Reader) -> Result<Vec<Group>, Hold> {
    if r.d.len() < 8 || &r.d[..8] != b"JwwData." {
        return hold("bad_magic", 0);
    }
    r.p = 8;
    let ver = r.dw()?;
    if ver != JWW_SUPPORTED_VERSION {
        return hold("unsupported_version", 8);
    }
    r.cstring()?;
    r.skip(8)?;
    let mut groups = Vec::with_capacity(16);
    for _ in 0..16 {
        let state = r.dw()?;
        r.skip(4)?;
        r.skip(8)?;
        let prot = r.dw()?;
        let mut lay = [(0u32, 0u32); 16];
        for l in lay.iter_mut() {
            let a = r.dw()?;
            let b = r.dw()?;
            *l = (a, b);
        }
        groups.push(Group { state, prot, lay });
    }
    r.skip(14 * 4 + 5 * 4 + 4 + 4)?;
    r.skip(8 * 3)?;
    r.skip(4 + 4)?;
    r.skip(8 * 5)?;
    for _ in 0..(16 * 16) {
        r.cstring()?;
    }
    for _ in 0..16 {
        r.cstring()?;
    }
    r.skip(8 * 2 + 4 + 8 * 3 + 4 + 8 * 6)?;
    r.skip(8 * (3 * 8 + 4))?;
    r.skip(3 * 8 + 4 + 2 * 8 + 8 + 4)?;
    r.skip(10 * 8 + 8)?;
    r.skip(10 * 8)?;
    r.skip(10 * 16)?;
    r.skip(8 * 16)?;
    r.skip(5 * 20)?;
    r.skip(4 * 16)?;
    r.skip(12 * 4)?;
    r.skip(4 * 4 + 9 * 8)?;
    r.skip(2 * 4)?;
    r.skip(257 * 8)?;
    for _ in 0..257 {
        r.cstring()?;
        r.skip(4 + 4 + 8)?;
    }
    r.skip(33 * 16)?;
    for _ in 0..33 {
        r.cstring()?;
        r.skip(4 + 80)?;
    }
    r.skip(10 * 28)?;
    r.skip(8 * 3 + 4 * 2 + 8 * 2 + 4 + 8 * 6)?;
    Ok(groups)
}

struct Base {
    pstyle: u8,
    lay: u16,
    lgrp: u16,
}

fn read_base(r: &mut Reader) -> Result<Base, Hold> {
    r.skip(4)?;
    let pstyle = r.u8()?;
    r.skip(2 + 2)?;
    let lay = r.wd()?;
    let lgrp = r.wd()?;
    r.skip(2)?;
    Ok(Base { pstyle, lay, lgrp })
}

fn read_moji(r: &mut Reader) -> Result<Vec<u8>, Hold> {
    r.skip(8 * 4)?;
    r.skip(4)?;
    r.skip(8 * 3)?;
    r.skip(8)?;
    r.cstring()?;
    r.cstring()
}

/// (is_list, member_count, text)
fn read_body(r: &mut Reader, name: &[u8], b: &Base) -> Result<(bool, u32, Option<Vec<u8>>), Hold> {
    match name {
        b"CDataSen" => r.skip(8 * 4)?,
        b"CDataEnko" => r.skip(8 * 7 + 4)?,
        b"CDataTen" => {
            r.skip(8 * 2 + 4)?;
            if b.pstyle == 100 {
                r.skip(4 + 8 + 8)?;
            }
        }
        b"CDataMoji" => return Ok((false, 0, Some(read_moji(r)?))),
        b"CDataBlock" => r.skip(8 * 2 + 8 * 2 + 8 + 4)?,
        b"CDataSunpou" => {
            read_base(r)?;
            r.skip(8 * 4)?;
            read_base(r)?;
            let text = read_moji(r)?;
            r.skip(2)?;
            for _ in 0..2 {
                read_base(r)?;
                r.skip(8 * 4)?;
            }
            for _ in 0..4 {
                let tb = read_base(r)?;
                r.skip(8 * 2 + 4)?;
                if tb.pstyle == 100 {
                    r.skip(4 + 8 + 8)?;
                }
            }
            return Ok((false, 0, Some(text)));
        }
        b"CDataList" => {
            r.skip(4 + 4 + 4)?;
            r.cstring()?;
            let mut m = r.wd()? as u32;
            if m == 0xFFFF {
                m = r.dw()?;
            }
            return Ok((true, m, None));
        }
        _ => return hold("unsupported_class", r.p),
    }
    Ok((false, 0, None))
}

struct Item {
    source: &'static str,
    offset: usize,
    text: Vec<u8>,
    reasons: Vec<&'static str>,
}

fn parse_jww(raw: &[u8]) -> Result<Vec<Item>, Hold> {
    let mut r = Reader { d: raw, p: 0 };
    let groups = parse_header(&mut r)?;
    let mut c = r.wd()? as u32;
    if c == 0xFFFF {
        c = r.dw()?;
    }
    let n = raw.len();
    let mut classes: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();
    let mut idx: u32 = 1;
    let mut pend: u64 = 0;
    let mut counted_list_count = false;
    let mut block_defs: u32 = 0;
    let mut top_n: u32 = 0;
    let mut lists_n: u32 = 0;
    let mut items: Vec<Item> = Vec::new();
    while r.p < n {
        let off = r.p;
        let t = r.wd()?;
        if t == 0 {
            if !counted_list_count && top_n == c {
                counted_list_count = true;
            }
            continue;
        }
        let j: u32;
        if t == 0xFFFF {
            r.wd()?;
            let ln = r.wd()? as usize;
            if !(3..=40).contains(&ln) || r.p + ln > n {
                return hold("bad_class_tag", off);
            }
            classes.insert(idx, raw[r.p..r.p + ln].to_vec());
            r.p += ln;
            j = idx;
            idx += 1;
        } else if t == 0x7FFF || t == 0xFF7F {
            j = r.dw()? & 0x7FFF_FFFF;
        } else if t & 0x8000 != 0 {
            j = (t & 0x7FFF) as u32;
        } else {
            if counted_list_count {
                return hold("unknown_tag", off);
            }
            if r.p + 2 <= n {
                let nxt = u16::from_le_bytes([raw[r.p], raw[r.p + 1]]);
                if nxt == 0 || nxt == 0xFFFF || nxt & 0x8000 != 0 {
                    counted_list_count = true;
                    block_defs = t as u32;
                    continue;
                }
            }
            return hold("unknown_tag", off);
        }
        let name = match classes.get(&j) {
            Some(nm) => nm.clone(),
            None => return hold("undefined_class_ref", off),
        };
        if name == b"CDataList" {
            if pend != 0 {
                return hold("block_member_count_mismatch", off);
            }
        } else {
            pend = pend.saturating_sub(1);
        }
        if name == b"CDataList" {
            lists_n += 1;
        } else if !counted_list_count {
            top_n += 1;
        }
        let b = read_base(&mut r)?;
        let (is_list, members, text) = read_body(&mut r, &name, &b)?;
        idx += 1;
        if is_list {
            pend = members as u64;
        }
        if let Some(text) = text {
            if b.lgrp > 15 || b.lay > 15 {
                return hold("layer_index_out_of_range", off);
            }
            let source = if name == b"CDataMoji" { "moji" } else { "dimension" };
            let g = &groups[b.lgrp as usize];
            let (ls, lp) = g.lay[b.lay as usize];
            let mut reasons: Vec<&'static str> = Vec::new();
            if g.state == 0 {
                reasons.push("hidden_group");
            } else if ls == 0 {
                reasons.push("hidden_layer");
            }
            if g.prot != 0 || lp != 0 {
                reasons.push("protected");
            }
            items.push(Item { source, offset: off, text, reasons });
        }
    }
    if pend != 0 {
        return hold("block_member_count_mismatch_at_eof", r.p);
    }
    if !counted_list_count {
        return hold("block_definition_count_missing", r.p);
    }
    if top_n != c {
        return hold("entity_count_mismatch", r.p);
    }
    if lists_n != block_defs {
        return hold("block_definition_count_mismatch", r.p);
    }
    Ok(items)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    (from..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

fn scan_sxf(raw: &[u8]) -> Result<Vec<Item>, Hold> {
    let mut out = Vec::new();
    let n = raw.len();
    let mut i = 0;
    let mut in_str = false;
    while i < n {
        let c = raw[i];
        if c == 0x27 {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if !in_str && c == 0x2F && i + 1 < n && raw[i + 1] == 0x2A {
            let tail = if i + 5 <= n { &raw[i + 2..i + 5] } else { &raw[(i + 2).min(n)..n] };
            if tail == b"SXF" {
                match find(raw, b"SXF*/", i + 5) {
                    Some(end) => {
                        i = end + 5;
                        continue;
                    }
                    None => return hold("unterminated_sxf_block", i),
                }
            }
            match find(raw, b"*/", i + 2) {
                Some(end) => {
                    out.push(Item { source: "comment", offset: i, text: raw[i + 2..end].to_vec(), reasons: vec!["free_comment"] });
                    i = end + 2;
                    continue;
                }
                None => return hold("unterminated_comment", i),
            }
        }
        i += 1;
    }
    if in_str {
        return hold("unterminated_string", n);
    }
    Ok(out)
}

fn norm_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

fn detect_format(path: &Path, fmt: &str) -> Option<String> {
    if fmt != "auto" {
        return Some(fmt.to_string());
    }
    match path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("jww") => Some("jww".to_string()),
        Some("sfc") => Some("sfc".to_string()),
        Some("p21") => Some("p21".to_string()),
        _ => None,
    }
}

fn exit_of(status: &str) -> i32 {
    match status {
        "PASS" => 0,
        "REJECT" => 10,
        "OUT_OF_SCOPE" => 11,
        _ => 12,
    }
}

fn base_record(path: &Path, kind: &str, raw: Option<&[u8]>) -> Value {
    json!({
        "schema": SCHEMA,
        "gate_stage": "GATE_1_INGRESS_GEOM",
        "input_path": path.to_string_lossy().replace('\\', "/"),
        "input_kind": kind,
        "input_bytes": raw.map(|r| r.len()).unwrap_or(0),
        "input_sha256": raw.map(sha256_hex),
    })
}

fn finish(mut rec: Value, status: &str, rule: Option<&str>, checks: Vec<Value>, reasons: Vec<String>, t_start: &str) -> Value {
    let t_end = Utc::now().to_rfc3339();
    let t_end = if t_end.as_str() < t_start { t_start.to_string() } else { t_end };
    let o = rec.as_object_mut().expect("record is an object");
    o.insert("geom_precheck_status".into(), json!(status));
    o.insert("verdict".into(), json!(if status == "PASS" { "ACCEPT" } else { status }));
    o.insert("exit_code".into(), json!(exit_of(status)));
    o.insert("violated_rule".into(), json!(rule));
    o.insert("retryable".into(), json!(status != "PASS"));
    o.insert("checks".into(), Value::Array(checks));
    o.insert("reasons".into(), json!(reasons));
    o.insert("time_anchor".into(), json!({"retrieval_time": t_start, "execution_time": t_start, "receipt_time": t_end}));
    o.insert("authority_effect".into(), json!("NONE"));
    o.insert("canonical_effect".into(), json!("NONE"));
    o.insert("human_gate".into(), json!("NOT_EXECUTED"));
    o.insert("external_effect_allowed".into(), json!(false));
    rec
}

fn quarantine(input: &Path, fmt: &str) -> (Value, Option<Vec<String>>) {
    let t_start = Utc::now().to_rfc3339();
    let raw = match read_capped(input, MAX_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            let rec = base_record(input, fmt, None);
            return (
                finish(rec, "ERROR", Some("INPUT_UNREADABLE"), vec![json!({"name": "file_readable", "passed": false})], vec![format!("Input unreadable: {}", e.describe())], &t_start),
                None,
            );
        }
    };
    let eff = match detect_format(input, fmt) {
        Some(e) => e,
        None => {
            let rec = base_record(input, fmt, Some(&raw));
            return (
                finish(rec, "ERROR", Some("FORMAT_UNDETERMINED"), vec![json!({"name": "format_determined", "passed": false})], vec!["Cannot determine the format from the file extension; pass --format".to_string()], &t_start),
                None,
            );
        }
    };
    let mut rec = base_record(input, &eff, Some(&raw));
    if raw.is_empty() {
        return (
            finish(rec, "REJECT", Some("GATE_1_QUARANTINE_REJECT"), vec![json!({"name": "non_empty_file", "passed": false})], vec!["Input file is 0 bytes".to_string()], &t_start),
            None,
        );
    }
    let mut checks: Vec<Value> = vec![json!({"name": "non_empty_file", "passed": true})];
    let mut reasons: Vec<String> = Vec::new();
    let mut items: Vec<Item> = Vec::new();
    let mut status = "PASS";
    let mut rule: Option<&str> = None;
    let mut advisories: Vec<String> = Vec::new();
    let mut jww_version: Option<u32> = None;
    let profile = match eff.as_str() {
        "jww" => "CAD-JWW-V700",
        "sfc" => "CAD-SXF-SFC",
        _ => "CAD-SXF-P21",
    };
    let res: Result<(), Hold> = (|| {
        if eff == "jww" {
            let has_sig = raw.starts_with(b"JwwData.");
            checks.push(json!({"name": "jww_signature", "passed": has_sig}));
            if !has_sig {
                return hold("bad_magic", 0);
            }
            if raw.len() < 12 {
                return hold("truncated", 8);
            }
            let ver = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            jww_version = Some(ver);
            let ok_ver = ver == JWW_SUPPORTED_VERSION;
            checks.push(json!({"name": "jww_version_supported", "passed": ok_ver}));
            if !ok_ver {
                status = "OUT_OF_SCOPE";
                rule = Some("GATE_1_CAD_UNSUPPORTED_VERSION");
                reasons.push(format!("JWW version {} is not supported (only {})", ver, JWW_SUPPORTED_VERSION));
            } else {
                items = parse_jww(&raw)?;
                checks.push(json!({"name": "jww_structure_closed", "passed": true}));
                let bad = items.iter().find(|it| decode_symbol_bytes(&it.text, SymbolCodepage::Cp932).is_err()).map(|it| it.offset);
                checks.push(json!({"name": "jww_text_cp932_valid", "passed": bad.is_none()}));
                if let Some(off) = bad {
                    status = "REJECT";
                    rule = Some("GATE_1_QUARANTINE_REJECT");
                    reasons.push(format!("JWW text is not valid CP932 (entity at byte offset {})", off));
                }
            }
        } else {
            let hdr_ok = raw.starts_with(b"ISO-10303-21;");
            checks.push(json!({"name": "sxf_header_signature", "passed": hdr_ok}));
            if !hdr_ok {
                return hold("bad_header", 0);
            }
            if eff == "p21" {
                let nonascii = raw.iter().position(|&b| b >= 0x80);
                checks.push(json!({"name": "p21_ascii_only", "passed": nonascii.is_none()}));
                if let Some(o) = nonascii {
                    status = "REJECT";
                    rule = Some("GATE_1_QUARANTINE_REJECT");
                    reasons.push(format!("P21 contains a non-ASCII byte at offset {}", o));
                }
            }
            if status == "PASS" {
                let bad = validate_cp932_bytes(&raw).err();
                checks.push(json!({"name": "sxf_cp932_valid_bytes", "passed": bad.is_none()}));
                if let Some(o) = bad {
                    status = "REJECT";
                    rule = Some("GATE_1_QUARANTINE_REJECT");
                    reasons.push(format!("Invalid CP932 byte sequence at offset {}", o));
                }
            }
            if status == "PASS" {
                items = scan_sxf(&raw)?;
                checks.push(json!({"name": "sxf_comments_terminated", "passed": true}));
                advisories.push("SFC/P21 annotation strings are not extracted; only the comment layer is checked".to_string());
            }
        }
        Ok(())
    })();
    if let Err(h) = res {
        status = "REJECT";
        rule = Some("GATE_1_QUARANTINE_REJECT");
        let name = if eff == "jww" {
            if h.reason == "bad_magic" { "jww_signature" } else { "jww_structure_closed" }
        } else if h.reason.starts_with("unterminated") {
            "sxf_comments_terminated"
        } else {
            "sxf_header_signature"
        };
        if !checks.iter().any(|c| c["name"] == name) {
            checks.push(json!({"name": name, "passed": false}));
        }
        reasons.push(format!("{} structure rejected: {} at byte offset {}", eff.to_uppercase(), h.reason, h.off));
        items = Vec::new();
    }

    let is_withheld = |it: &Item| it.reasons.iter().any(|r| matches!(*r, "hidden_group" | "hidden_layer" | "free_comment"));
    let mut visible: Option<Vec<String>> = None;
    if eff == "jww" && status == "PASS" {
        let v: Vec<String> = items
            .iter()
            .filter(|it| !is_withheld(it))
            .map(|it| norm_line(&decode_symbol_bytes(&it.text, SymbolCodepage::Cp932).unwrap_or_default()))
            .collect();
        visible = Some(v);
    }
    let withheld: Vec<&Item> = items.iter().filter(|it| is_withheld(it)).collect();
    let vis_hash = visible.as_ref().map(|v| {
        let mut s = String::new();
        for l in v {
            s.push_str(l);
            s.push('\n');
        }
        sha256_hex(s.as_bytes())
    });
    let ok = status == "PASS";
    let listed: Vec<Value> = if ok {
        withheld
            .iter()
            .take(MAX_WITHHELD_LISTED)
            .enumerate()
            .map(|(k, it)| {
                json!({
                    "ordinal": k,
                    "offset": it.offset,
                    "source": it.source,
                    "reasons": it.reasons.iter().filter(|r| **r != "protected").collect::<Vec<_>>(),
                    "text_bytes": it.text.len(),
                    "text_sha256": sha256_hex(&it.text),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let q = json!({
        "format": eff,
        "profile_id": profile,
        "jww_version": jww_version,
        "visible_text_count": visible.as_ref().map(|v| v.len()),
        "visible_text_sha256": vis_hash,
        "withheld_count": if ok { withheld.len() } else { 0 },
        "protected_visible_count": if ok { items.iter().filter(|it| it.reasons.contains(&"protected") && !is_withheld(it)).count() } else { 0 },
        "withheld": listed,
        "withheld_truncated": ok && withheld.len() > MAX_WITHHELD_LISTED,
        "withheld_text_echoed": false,
        "advisories": advisories,
    });
    rec.as_object_mut().expect("record is an object").insert("cad_quarantine".into(), q);
    (finish(rec, status, rule, checks, reasons, &t_start), visible)
}

fn push_check_reason(rec: &mut Value, check: &str, reason: &str) {
    if let Some(a) = rec.get_mut("checks").and_then(|v| v.as_array_mut()) {
        a.push(json!({"name": check, "passed": false}));
    }
    if let Some(a) = rec.get_mut("reasons").and_then(|v| v.as_array_mut()) {
        a.push(json!(reason));
    }
}

/// Output-path guards shared with geom-precheck. `data` None means: check only.
fn guard_out(out_p: &Path, input_p: &Path, rec: &mut Value, what: &str, tag: &str, data: Option<&[u8]>, inapplicable: bool) {
    let flag = format!("--{}", what.replace('_', "-"));
    let mut hostile = false;
    let mut note: Option<(String, String, String)> = None;
    if let Some(why) = hostile_reason(out_p) {
        hostile = true;
        note = Some((format!("{}_HOSTILE_PATH", tag), format!("{}_safe_path", what), format!("{} refused: {}", flag, why)));
    } else if paths_alias(out_p, input_p) {
        note = Some((
            format!("{}_COLLISION", tag),
            format!("{}_no_collision", what),
            format!("{} must not alias the input file (same path, hard link, symlink or junction)", flag),
        ));
    } else if inapplicable {
        note = Some((
            format!("{}_NOT_APPLICABLE", tag),
            format!("{}_applicable", what),
            format!("{} is only valid for a format that yields visible text (jww)", flag),
        ));
    } else if let Some(d) = data {
        if let Err(e) = write_atomic(out_p, d) {
            note = Some((format!("{}_WRITE_FAILED", tag), format!("{}_written", what), format!("{} could not be written: {}", flag, e)));
        }
    }
    let Some((rule, check, reason)) = note else { return };
    eprintln!("[ERROR] {}", reason);
    push_check_reason(rec, &check, &reason);
    let cur = rec["exit_code"].as_i64().unwrap_or(12);
    if hostile {
        rec["geom_precheck_status"] = json!("ERROR");
        rec["verdict"] = json!("SECURITY_VIOLATION");
        rec["exit_code"] = json!(13);
        rec["violated_rule"] = json!(rule);
        rec["retryable"] = json!(false);
    } else if cur == 0 {
        rec["geom_precheck_status"] = json!("ERROR");
        rec["verdict"] = json!("INCONCLUSIVE");
        rec["exit_code"] = json!(12);
        rec["violated_rule"] = json!(rule);
        rec["retryable"] = json!(true);
    }
}

pub fn run_cad_quarantine(input: &Path, fmt: &str, json_out: Option<&Path>, text_out: Option<&Path>) -> i32 {
    let (mut rec, visible) = quarantine(input, fmt);
    if let Some(tp) = text_out {
        let ok_fmt = rec["input_kind"] == "jww";
        let code = rec["exit_code"].as_i64().unwrap_or(12);
        let data: Option<Vec<u8>> = match (&visible, code) {
            (Some(v), 0) => {
                let mut s = String::new();
                for l in v {
                    s.push_str(l);
                    s.push('\n');
                }
                Some(s.into_bytes())
            }
            _ => None,
        };
        guard_out(tp, input, &mut rec, "text_out", "TEXT_OUT", data.as_deref(), !ok_fmt && matches!(code, 0 | 10 | 11));
    }
    if let Some(jp) = json_out {
        let pre_hostile = hostile_reason(jp).is_some() || paths_alias(jp, input);
        let data = if pre_hostile { None } else { Some(format!("{}\n", serde_json::to_string_pretty(&rec).unwrap_or_default()).into_bytes()) };
        guard_out(jp, input, &mut rec, "json_out", "JSON_OUT", data.as_deref(), false);
    }
    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
    rec["exit_code"].as_i64().unwrap_or(12) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CP932 boundary: encoding_rs (WHATWG Shift_JIS) against the vectors produced by the Python
    /// reference decoder (`tests/vectors/cp932_decode_vectors.txt`, one line per single byte and per
    /// lead/trail pair: hex, then `U+XXXX` or `REJECT`). Any difference in accept/reject or in the
    /// decoded code point fails the test.
    #[test]
    fn cp932_boundary_vectors_match_python() {
        let vectors = include_str!("../../../tests/vectors/cp932_decode_vectors.txt");
        let mut n = 0usize;
        let mut rejected = 0usize;
        for line in vectors.lines() {
            let (hex, want) = line.split_once(' ').expect("vector line");
            let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            // DV's acceptance rule (decode_symbol_bytes through SHIFT_JIS) plus the explicit single-byte rule
            let got = match decode_symbol_bytes(&bytes, SymbolCodepage::Cp932) {
                Ok(s) if s.chars().count() == 1 => format!("U+{:04X}", s.chars().next().unwrap() as u32),
                _ => "REJECT".to_string(),
            };
            if want == "REJECT" {
                rejected += 1;
            }
            assert_eq!(got, want, "byte sequence {} decodes differently (Rust {} / Python {})", hex, got, want);
            n += 1;
        }
        assert!(n > 11000, "vector file is unexpectedly short: {}", n);
        assert!(rejected >= 4, "the four undefined single bytes must be in the vectors as REJECT");
    }
}
