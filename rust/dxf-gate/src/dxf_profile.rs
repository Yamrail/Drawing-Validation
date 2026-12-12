//! Deterministic DXF Version-Profile Validator (MC0.0 -> AC1032, 1982-2026).
//! Zero new external crates (uses workspace serde_json only); zero panics on hostile or truncated DXF inputs.
//!
//! Profiles:
//!   - DXF-PBIN-BINARY: 22-byte Binary DXF sentinel ("AutoCAD Binary DXF\r\n\x1a\x00") plus minimal SECTION/EOF check.
//!   - DXF-P0-LEGACY-ASCII: MC0.0, AC1.2, AC1.40, AC1.50, AC2.10, AC1002, AC1003, AC1004, AC1006
//!   - DXF-P1-CODEPAGE: AC1009, AC1012, AC1014, AC1015, AC1018 (strict $DWGCODEPAGE + TABLES guard)
//!   - DXF-P2-UTF8: AC1021, AC1024, AC1027, AC1032 (strict UTF-8 mandatory)
//!   - DXF-PUNK-FAIL-CLOSED: Unknown $ACADVER -> Exit 11 (OUT_OF_SCOPE) only when sole failure; otherwise Exit 10 (REJECT).
//!
//! DESIGN BOUNDARIES & LIMITATIONS (Honest Disclosure):
//!   1. CP932 byte validation (`validate_cp932_bytes`) is a structural lead/trail byte state machine
//!      (ASCII + halfwidth katakana 0xA1..=0xDF + 2-byte pairs [0x81..=0x9F | 0xE0..=0xFC] +
//!      [0x40..=0x7E | 0x80..=0xFC]). It does NOT embed a full JIS X 0208 code-point table;
//!      unassigned/user-defined CP932 byte pairs are structurally accepted.
//!   2. Short 2-3 byte sequences can be ambiguous between valid CP932 and valid UTF-8
//!      (e.g., 0xE3 0x81 0xA1 is both CP932 kanji+halfwidth-kana and UTF-8 U+3061; 0xC2 0xB0 is
//!      both CP932 halfwidth-kana pair and UTF-8 degree sign). To suppress false positives on
//!      short ambiguous CP932 sequences while catching mixed CP932+UTF-8 files, the P1 UTF-8
//!      mis-encoding guard evaluates per non-ASCII value line and triggers when any single line
//!      is strict UTF-8 with >= 2 CJK/Japanese chars (U+3000..=U+9FFF, U+FF00..=U+FFEF), or
//!      when all non-ASCII lines are strict UTF-8 with >= 2 total CJK chars.
//!   3. Non-CJK UTF-8 symbols outside U+3000..=U+9FFF / U+FF00..=U+FFEF (e.g., U+00B0, U+00B1,
//!      arrows, supplementary-plane kanji) are not flagged by the UTF-8 Japanese heuristic alone.
//!   4. DXF-P0-LEGACY-ASCII and DXF-P1-CODEPAGE without $DWGCODEPAGE default to `ansi_1252`
//!      (single-byte code page; symbol names decode as cp932 if $DWGCODEPAGE is absent under P1;
//!      CP932 byte validation runs only when a 932/SJIS code page is declared; the P1 UTF-8
//!      Japanese guard still runs).

use encoding_rs::{SHIFT_JIS, WINDOWS_1252};
use serde_json::{json, Value};

const BINARY_DXF_SENTINEL: &[u8; 22] = b"AutoCAD Binary DXF\r\n\x1a\x00";

const P0_VERSIONS: [&str; 9] = [
    "MC0.0", "AC1.2", "AC1.40", "AC1.50", "AC2.10", "AC1002", "AC1003", "AC1004", "AC1006",
];
const P1_VERSIONS: [&str; 5] = ["AC1009", "AC1012", "AC1014", "AC1015", "AC1018"];
const P1_R12_STRICT_VERSIONS: [&str; 3] = ["AC1009", "AC1012", "AC1014"];
const P2_VERSIONS: [&str; 4] = ["AC1021", "AC1024", "AC1027", "AC1032"];
const SYMBOL_TABLE_TYPES: [&str; 8] = [
    "LAYER", "LTYPE", "STYLE", "DIMSTYLE", "UCS", "VIEW", "VPORT", "APPID",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolCodepage {
    Utf8,
    Cp932,
    Cp1252,
}

impl SymbolCodepage {
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolCodepage::Utf8 => "utf-8",
            SymbolCodepage::Cp932 => "cp932",
            SymbolCodepage::Cp1252 => "cp1252",
        }
    }
}

/// `$DWGCODEPAGE` declaration classes (identical in the Python reference):
/// - `Absent`: no value (absent or empty)
/// - `Cp932`: an exact member of `CP932_NAMES`
/// - `Unrecognized`: non-ASCII, or mentions 932 / SJIS / SHIFT / JIS without being an exact member
/// - `Other`: any other ASCII value (decoded as a single-byte Windows code page)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodepageDecl {
    Absent,
    Cp932,
    Unrecognized,
    Other,
}

const CP932_NAMES: [&str; 10] = [
    "ANSI_932", "DOS932", "CP932", "MS932", "WINDOWS-31J", "SJIS", "SHIFT_JIS", "SHIFT-JIS",
    "SHIFTJIS", "X-SJIS",
];

pub fn classify_dwgcodepage(dwgcodepage: Option<&str>) -> CodepageDecl {
    let Some(cp) = dwgcodepage.filter(|s| !s.is_empty()) else {
        return CodepageDecl::Absent;
    };
    let up = cp.to_ascii_uppercase();
    if CP932_NAMES.contains(&up.as_str()) {
        return CodepageDecl::Cp932;
    }
    if !up.is_ascii() {
        return CodepageDecl::Unrecognized;
    }
    if up.contains("932") || up.contains("SJIS") || up.contains("SHIFT") || up.contains("JIS") {
        return CodepageDecl::Unrecognized;
    }
    CodepageDecl::Other
}

pub fn resolve_symbol_codepage(profile_id: &str, dwgcodepage: Option<&str>) -> SymbolCodepage {
    if profile_id == "DXF-P2-UTF8" {
        return SymbolCodepage::Utf8;
    }
    match classify_dwgcodepage(dwgcodepage) {
        CodepageDecl::Cp932 | CodepageDecl::Unrecognized => SymbolCodepage::Cp932,
        CodepageDecl::Other => SymbolCodepage::Cp1252,
        CodepageDecl::Absent => {
            if profile_id == "DXF-P1-CODEPAGE" {
                // Jw_cad / legacy R12 exports omit $DWGCODEPAGE and use CP932
                SymbolCodepage::Cp932
            } else {
                SymbolCodepage::Cp1252
            }
        }
    }
}

/// F-04: Returns true only for explicitly supported symbol codepages so repair refuses
/// unsupported CJK/non-Latin codepages (e.g., ANSI_936, ANSI_949, ANSI_950, ANSI_1251).
pub fn is_supported_symbol_codepage(profile_id: &str, dwgcodepage: Option<&str>) -> bool {
    if profile_id == "DXF-P2-UTF8" || profile_id == "DXF-P0-LEGACY-ASCII" {
        return true;
    }
    if profile_id == "DXF-P1-CODEPAGE" {
        let Some(cp) = dwgcodepage.filter(|s| !s.is_empty()) else {
            return true;
        };
        let up = cp.to_ascii_uppercase();
        return classify_dwgcodepage(Some(cp)) == CodepageDecl::Cp932
            || up == "ANSI_1252"
            || up == "ASCII"
            || up == "ISO8859_1"
            || up == "ISO8859-1";
    }
    false
}

pub fn is_r12_strict_symbol_rules(profile_id: &str, acadver: Option<&str>) -> bool {
    if profile_id == "DXF-P0-LEGACY-ASCII" {
        return true;
    }
    if profile_id == "DXF-P1-CODEPAGE" {
        if let Some(v) = acadver {
            let up = v.to_ascii_uppercase();
            return P1_R12_STRICT_VERSIONS.contains(&up.as_str());
        }
    }
    false
}

pub fn decode_symbol_bytes(raw: &[u8], cp: SymbolCodepage) -> Result<String, &'static str> {
    match cp {
        SymbolCodepage::Utf8 => std::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|_| "invalid UTF-8 bytes"),
        SymbolCodepage::Cp932 => {
            let (cow, had_errors) = SHIFT_JIS.decode_without_bom_handling(raw);
            if had_errors {
                Err("invalid CP932 bytes")
            } else {
                Ok(cow.into_owned())
            }
        }
        SymbolCodepage::Cp1252 => {
            // R4-4: WHATWG windows-1252 maps the five undefined bytes to C1 controls; refuse
            // them, matching the Python reference.
            if raw.iter().any(|&b| matches!(b, 0x81 | 0x8D | 0x8F | 0x90 | 0x9D)) {
                return Err("invalid CP1252 bytes");
            }
            let (cow, had_errors) = WINDOWS_1252.decode_without_bom_handling(raw);
            if had_errors {
                Err("invalid CP1252 bytes")
            } else {
                Ok(cow.into_owned())
            }
        }
    }
}

pub fn encode_symbol_str(s: &str, cp: SymbolCodepage) -> Result<Vec<u8>, &'static str> {
    match cp {
        SymbolCodepage::Utf8 => Ok(s.as_bytes().to_vec()),
        SymbolCodepage::Cp932 => {
            let (cow, _, had_errors) = SHIFT_JIS.encode(s);
            if had_errors {
                Err("unencodable CP932 char")
            } else {
                Ok(cow.into_owned())
            }
        }
        SymbolCodepage::Cp1252 => {
            let (cow, _, had_errors) = WINDOWS_1252.encode(s);
            if had_errors {
                Err("unencodable CP1252 char")
            } else {
                Ok(cow.into_owned())
            }
        }
    }
}

pub fn is_forbidden_symbol_char(ch: char, r12_strict: bool) -> bool {
    let cp = ch as u32;
    if cp <= 0x1F || cp == 0x7F {
        return true;
    }
    if matches!(
        ch,
        '<' | '>' | '/' | '\\' | '"' | ':' | ';' | '?' | '*' | '|' | ',' | '=' | '`'
    ) {
        return true;
    }
    if r12_strict && matches!(ch, '~' | ' ') {
        return true;
    }
    false
}

pub fn allows_leading_star(namespace: &str) -> bool {
    namespace == "BLOCK" || namespace == "VPORT"
}

pub fn check_symbol_name_bytes(
    namespace: &str,
    raw: &[u8],
    cp: SymbolCodepage,
    r12_strict: bool,
) -> Result<(), String> {
    if raw.is_empty() {
        return Err("empty symbol name".to_string());
    }
    let decoded = decode_symbol_bytes(raw, cp)
        .map_err(|e| format!("undecodable {} symbol bytes ({})", cp.as_str(), e))?;
    let check_slice = if allows_leading_star(namespace) && decoded.starts_with('*') {
        &decoded[1..]
    } else {
        decoded.as_str()
    };
    for ch in check_slice.chars() {
        if is_forbidden_symbol_char(ch, r12_strict) {
            return Err(format!("forbidden char U+{:04X}", ch as u32));
        }
    }
    if r12_strict {
        if raw.len() > 31 {
            return Err(format!("encoded length {} > 31 bytes", raw.len()));
        }
    } else if decoded.chars().count() > 255 {
        return Err(format!("length {} > 255 chars", decoded.chars().count()));
    }
    Ok(())
}

pub struct DxfValidationResult {
    pub profile_id: String,
    pub acadver: Option<String>,
    pub dwgcodepage: Option<String>,
    pub effective_encoding: String,
    pub insunits_present: bool,
    pub advisories: Vec<String>,
    pub checks: Vec<Value>,
    pub reasons: Vec<String>,
    /// True ONLY when unknown $ACADVER is the sole failure (maps to Exit 11 OUT_OF_SCOPE).
    pub out_of_scope: bool,
}

impl DxfValidationResult {
    pub fn to_profile_json(&self) -> Value {
        json!({
            "profile_id": self.profile_id,
            "acadver": self.acadver,
            "dwgcodepage": self.dwgcodepage,
            "effective_encoding": self.effective_encoding,
            "insunits_present": self.insunits_present,
            "advisories": self.advisories,
        })
    }
}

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
    if idx >= b.len() {
        return None;
    }
    if !b[idx..].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse::<i32>().ok()
}

fn split_lines_bytes(raw: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\n' {
            let end = if i > start && raw[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            out.push(&raw[start..end]);
            start = i + 1;
        }
        i += 1;
    }
    if start < raw.len() {
        let mut end = raw.len();
        if end > start && raw[end - 1] == b'\r' {
            end -= 1;
        }
        out.push(&raw[start..end]);
    }
    out
}

/// Structural CP932 (Shift-JIS) byte-sequence validator (zero external crates).
/// Returns Ok(()) if every byte forms a structurally valid CP932 sequence.
pub(crate) fn validate_cp932_bytes(data: &[u8]) -> Result<(), usize> {
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        if b0 < 0x80 {
            if b0 == 0x00 || (b0 < 0x20 && !matches!(b0, b'\t' | b'\n' | b'\r')) || b0 == 0x7F {
                return Err(i);
            }
            i += 1;
        } else if (0xA1..=0xDF).contains(&b0) {
            i += 1;
        } else if (0x81..=0x9F).contains(&b0) || (0xE0..=0xFC).contains(&b0) {
            if i + 1 >= data.len() {
                return Err(i);
            }
            let b1 = data[i + 1];
            if (0x40..=0x7E).contains(&b1) || (0x80..=0xFC).contains(&b1) {
                i += 2;
            } else {
                return Err(i);
            }
        } else {
            return Err(i);
        }
    }
    Ok(())
}

/// Count UTF-8 CJK/Japanese characters (U+3000..=U+9FFF or U+FF00..=U+FFEF).
fn count_utf8_cjk_chars(s: &str) -> usize {
    s.chars()
        .filter(|&c| {
            let cp = c as u32;
            (0x3000..=0x9FFF).contains(&cp) || (0xFF00..=0xFFEF).contains(&cp)
        })
        .count()
}

/// Check if group code is a DXF floating-point coordinate/numeric code.
fn is_coord_group_code(code: i32) -> bool {
    (10..=59).contains(&code) || (140..=149).contains(&code) || (210..=239).contains(&code)
}

/// Strict finite ASCII decimal float check (rejects NaN, Inf, MSVC 1.#IND/1.#QNAN0/1.#INF00,
/// NAN(IND), 1E999 overflow, and any non-numeric token while accepting valid DXF floats).
fn is_valid_finite_dxf_float(val_ascii: &str) -> bool {
    let b = val_ascii.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0usize;
    if matches!(b[i], b'+' | b'-') {
        i += 1;
    }
    let mut int_digits = 0usize;
    while i < b.len() && b[i].is_ascii_digit() {
        int_digits += 1;
        i += 1;
    }
    let mut frac_digits = 0usize;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            frac_digits += 1;
            i += 1;
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return false;
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < b.len() && b[i].is_ascii_digit() {
            exp_digits += 1;
            i += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }
    if i != b.len() {
        return false;
    }
    match val_ascii.parse::<f64>() {
        Ok(v) => v.is_finite(),
        Err(_) => false,
    }
}

fn classify_profile(acadver: Option<&str>) -> &'static str {
    let Some(v) = acadver else {
        return "DXF-PUNK-FAIL-CLOSED";
    };
    let up = v.to_ascii_uppercase();
    if P0_VERSIONS.contains(&up.as_str()) {
        "DXF-P0-LEGACY-ASCII"
    } else if P1_VERSIONS.contains(&up.as_str()) {
        "DXF-P1-CODEPAGE"
    } else if P2_VERSIONS.contains(&up.as_str()) {
        "DXF-P2-UTF8"
    } else {
        "DXF-PUNK-FAIL-CLOSED"
    }
}

pub fn validate_dxf_by_version_profile(raw: &[u8]) -> DxfValidationResult {
    let mut checks: Vec<Value> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut advisories: Vec<String> = Vec::new();

    // 1. Binary DXF 22-byte sentinel + minimal structure & EOF verification (fail-closed)
    if raw.len() >= 22 && &raw[..22] == BINARY_DXF_SENTINEL {
        let rest = &raw[22..];
        let has_section_start =
            rest.starts_with(b"\x00SECTION\x00") || rest.starts_with(b"\x00\x00SECTION\x00");
        let has_eof_end = rest.ends_with(b"\x00EOF\x00");
        let bin_ok = !rest.is_empty() && has_section_start && has_eof_end;

        checks.push(json!({"name": "dxf_binary_sentinel", "passed": true}));
        checks.push(json!({"name": "dxf_binary_structure", "passed": bin_ok}));
        if !bin_ok {
            reasons.push(
                "Binary DXF sentinel present but missing valid SECTION start or EOF terminator"
                    .to_string(),
            );
        } else {
            advisories.push(
                "Binary DXF sentinel and SECTION/EOF framing verified; text UTF-8 validator bypassed"
                    .to_string(),
            );
        }
        return DxfValidationResult {
            profile_id: "DXF-PBIN-BINARY".to_string(),
            acadver: None,
            dwgcodepage: None,
            effective_encoding: "binary_dxf".to_string(),
            insunits_present: false,
            advisories,
            checks,
            reasons,
            out_of_scope: false,
        };
    }

    // 2. Reject NUL bytes in text DXF
    let has_nul = raw.contains(&0u8);
    checks.push(json!({"name": "no_nul_bytes", "passed": !has_nul}));
    if has_nul {
        reasons.push("NUL byte (0x00) detected in text DXF payload".to_string());
    }

    // Detect BOM
    let has_utf8_bom = raw.starts_with(&[0xEF, 0xBB, 0xBF]);
    let has_utf16_bom = raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]);
    if has_utf16_bom {
        checks.push(json!({"name": "no_utf16_bom", "passed": false}));
        reasons.push("UTF-16 BOM detected in text DXF payload".to_string());
    }

    let body = if has_utf8_bom { &raw[3..] } else { raw };
    let lines = split_lines_bytes(body);

    // 3. Pair framing + section/TABLES structural scan
    let mut acadver: Option<String> = None;
    let mut duplicate_acadver = false;
    let mut dwgcodepage: Option<String> = None;
    let mut duplicate_dwgcodepage = false;
    let mut insunits_present = false;
    let mut insunits_outside_header = false;
    let mut illegal_tables_gc65_line: Option<usize> = None;
    let mut nan_inf_coord_line: Option<usize> = None;
    let mut bad_group_code_line: Option<usize> = None;
    let mut section_open = false;
    let mut current_section: Option<String> = None;
    let mut current_header_var: Option<String> = None;
    let mut table_open = false;
    let mut unclosed_table = false;
    let mut current_table_name: Option<String> = None;
    let mut current_record_type: Option<String> = None;
    let mut current_entity: Option<String> = None;
    let mut has_eof = false;
    let mut seen_sections: Vec<String> = Vec::new();
    let mut non_ascii_val_lines: Vec<(usize, &[u8])> = Vec::new();
    let mut symbol_occurrences: Vec<(usize, String, &[u8])> = Vec::new();

    let mut i = 0usize;
    while i + 1 < lines.len() {
        let code_b = trim_ascii_bytes(lines[i]);
        let val_b = lines[i + 1];
        let code_line_no = i + 1;
        i += 2;

        let Some(code) = parse_strict_ascii_i32(code_b) else {
            bad_group_code_line = Some(code_line_no);
            break;
        };

        if val_b.iter().any(|&b| b >= 0x80) {
            non_ascii_val_lines.push((code_line_no + 1, val_b));
        }

        let val_trim_upper = ascii_upper_lossy(trim_ascii_bytes(val_b));

        if is_coord_group_code(code)
            && nan_inf_coord_line.is_none()
            && !is_valid_finite_dxf_float(&val_trim_upper)
        {
            nan_inf_coord_line = Some(code_line_no + 1);
        }

        if code == 0 {
            if val_trim_upper == "EOF" {
                has_eof = true;
                break;
            } else if val_trim_upper == "SECTION" {
                if section_open {
                    reasons.push(format!(
                        "Nested SECTION without ENDSEC near line {}",
                        code_line_no
                    ));
                }
                if table_open {
                    unclosed_table = true;
                }
                section_open = true;
                current_section = None;
                current_header_var = None;
                table_open = false;
                current_table_name = None;
                current_record_type = None;
                current_entity = None;
            } else if val_trim_upper == "ENDSEC" {
                if !section_open {
                    reasons.push(format!(
                        "Unexpected ENDSEC without SECTION near line {}",
                        code_line_no
                    ));
                }
                if table_open {
                    unclosed_table = true;
                }
                section_open = false;
                current_section = None;
                current_header_var = None;
                table_open = false;
                current_table_name = None;
                current_record_type = None;
                current_entity = None;
            } else if current_section.as_deref() == Some("TABLES") {
                if val_trim_upper == "TABLE" {
                    if table_open {
                        unclosed_table = true;
                    }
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
            seen_sections.push(val_trim_upper.clone());
            current_section = Some(val_trim_upper);
            current_entity = None;
        } else if current_section.as_deref() == Some("HEADER") {
            if code == 9 {
                current_header_var = Some(val_trim_upper);
            } else if current_header_var.as_deref() == Some("$ACADVER") && code == 1 {
                if !val_trim_upper.is_empty() {
                    if acadver.is_some() {
                        duplicate_acadver = true;
                    } else {
                        acadver = Some(val_trim_upper);
                    }
                }
            } else if current_header_var.as_deref() == Some("$DWGCODEPAGE") && code == 3 {
                if !val_trim_upper.is_empty() {
                    if dwgcodepage.is_some() {
                        duplicate_dwgcodepage = true;
                    } else {
                        dwgcodepage = Some(val_trim_upper);
                    }
                }
            } else if current_header_var.as_deref() == Some("$INSUNITS") && code == 70 {
                insunits_present = true;
            } else if current_header_var.as_deref() == Some("$CLAYER") && code == 8 && !val_b.is_empty() {
                symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
            } else if current_header_var.as_deref() == Some("$CELTYPE") && code == 6 && !val_b.is_empty() {
                symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
            } else if current_header_var.as_deref() == Some("$TEXTSTYLE") && code == 7 && !val_b.is_empty() {
                symbol_occurrences.push((code_line_no + 1, "STYLE".to_string(), val_b));
            } else if current_header_var.as_deref() == Some("$DIMSTYLE") && code == 2 && !val_b.is_empty() {
                symbol_occurrences.push((code_line_no + 1, "DIMSTYLE".to_string(), val_b));
            } else if matches!(
                current_header_var.as_deref(),
                Some("$DIMBLK") | Some("$DIMBLK1") | Some("$DIMBLK2") | Some("$DIMLDRBLK")
            ) && code == 1
                && !val_b.is_empty()
            {
                symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
            } else if current_header_var.as_deref() == Some("$DIMTXSTY") && code == 7 && !val_b.is_empty() {
                symbol_occurrences.push((code_line_no + 1, "STYLE".to_string(), val_b));
            } else if matches!(
                current_header_var.as_deref(),
                Some("$DIMLTYPE") | Some("$DIMLTEX1") | Some("$DIMLTEX2")
            ) && code == 6
                && !val_b.is_empty()
            {
                symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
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
                symbol_occurrences.push((code_line_no + 1, "UCS".to_string(), val_b));
            }
        } else {
            if code == 9 && val_trim_upper == "$INSUNITS" {
                insunits_outside_header = true;
            }
            if current_section.as_deref() == Some("TABLES") {
                if code == 2 && table_open && current_table_name.is_none() {
                    current_table_name = Some(val_trim_upper);
                } else if code == 2 && table_open {
                    if let Some(ref rec_ty) = current_record_type {
                        if rec_ty == "BLOCK_RECORD" {
                            symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
                        } else if rec_ty == "STYLE" && val_b.is_empty() {
                            // F-02: AutoCAD legitimately allows empty STYLE record names for SHX shape files (GC 70 bit 1).
                        } else if SYMBOL_TABLE_TYPES.contains(&rec_ty.as_str()) {
                            symbol_occurrences.push((code_line_no + 1, rec_ty.clone(), val_b));
                        }
                    }
                } else if code == 6
                    && table_open
                    && current_record_type.as_deref() == Some("LAYER")
                {
                    symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
                } else if matches!(code, 5..=7)
                    && table_open
                    && current_record_type.as_deref() == Some("DIMSTYLE")
                    && !val_b.is_empty()
                {
                    symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
                } else if code == 1001 && !val_b.is_empty() {
                    symbol_occurrences.push((code_line_no + 1, "APPID".to_string(), val_b));
                } else if code == 1003 && !val_b.is_empty() {
                    symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                } else if code == 65 && illegal_tables_gc65_line.is_none() {
                    // VPORT records in R2000+ (AC1015+) legitimately use group code 65 (UCSVP flag).
                    let is_vport = current_table_name.as_deref() == Some("VPORT")
                        || current_record_type.as_deref() == Some("VPORT");
                    if !is_vport {
                        illegal_tables_gc65_line = Some(code_line_no);
                    }
                }
            } else if current_section.as_deref() == Some("BLOCKS") {
                match (code, current_entity.as_deref()) {
                    (2, Some("BLOCK")) | (2, Some("INSERT")) | (2, Some("DIMENSION")) => {
                        symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
                    }
                    (3, Some("DIMENSION")) | (3, Some("LEADER")) | (3, Some("TOLERANCE")) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "DIMSTYLE".to_string(), val_b));
                    }
                    (3, Some("BLOCK")) | (2, Some("ENDBLK")) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
                    }
                    (8, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    (6, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
                    }
                    (7, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "STYLE".to_string(), val_b));
                    }
                    (1001, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "APPID".to_string(), val_b));
                    }
                    (1003, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    _ => {}
                }
            } else if current_section.as_deref() == Some("ENTITIES") {
                match (code, current_entity.as_deref()) {
                    (2, Some("INSERT")) | (2, Some("DIMENSION")) => {
                        symbol_occurrences.push((code_line_no + 1, "BLOCK".to_string(), val_b));
                    }
                    (3, Some("DIMENSION")) | (3, Some("LEADER")) | (3, Some("TOLERANCE")) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "DIMSTYLE".to_string(), val_b));
                    }
                    (8, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    (6, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
                    }
                    (7, Some(_)) => {
                        symbol_occurrences.push((code_line_no + 1, "STYLE".to_string(), val_b));
                    }
                    (1001, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "APPID".to_string(), val_b));
                    }
                    (1003, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    _ => {}
                }
            } else if current_section.as_deref() == Some("OBJECTS") {
                match (code, current_entity.as_deref()) {
                    (6, Some("MLINESTYLE")) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "LTYPE".to_string(), val_b));
                    }
                    (8, Some("LAYER_FILTER")) | (8, Some("LAYER_INDEX")) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    (1001, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "APPID".to_string(), val_b));
                    }
                    (1003, Some(_)) if !val_b.is_empty() => {
                        symbol_occurrences.push((code_line_no + 1, "LAYER".to_string(), val_b));
                    }
                    _ => {}
                }
            }
        }
    }

    let unpaired_trailing_line = !has_eof && bad_group_code_line.is_none() && i < lines.len();
    let any_unclosed_table = table_open || unclosed_table;
    let framing_ok = bad_group_code_line.is_none()
        && !unpaired_trailing_line
        && !section_open
        && !any_unclosed_table
        && has_eof
        && !seen_sections.is_empty();
    checks.push(json!({"name": "dxf_pair_and_section_framing", "passed": framing_ok}));
    if let Some(ln) = bad_group_code_line {
        reasons.push(format!("Corrupted DXF group-code integer at line {}", ln));
    }
    if unpaired_trailing_line {
        reasons.push("Odd-line truncation: unpaired trailing DXF line".to_string());
    }
    if section_open {
        reasons.push("Unclosed DXF SECTION (missing ENDSEC)".to_string());
    }
    if any_unclosed_table {
        reasons.push("Unclosed DXF TABLE (missing ENDTAB)".to_string());
    }
    if !has_eof {
        reasons.push("DXF missing EOF marker".to_string());
    }
    if seen_sections.is_empty() {
        reasons.push("DXF contains no valid SECTION block".to_string());
    }

    checks.push(json!({"name": "dxf_no_duplicate_acadver", "passed": !duplicate_acadver}));
    if duplicate_acadver {
        reasons.push("Duplicate $ACADVER declaration detected in HEADER section".to_string());
    }

    checks.push(json!({"name": "dxf_no_duplicate_dwgcodepage", "passed": !duplicate_dwgcodepage}));
    if duplicate_dwgcodepage {
        reasons.push("Duplicate $DWGCODEPAGE declaration detected in HEADER section".to_string());
    }

    checks.push(json!({"name": "dxf_no_nan_inf_coords", "passed": nan_inf_coord_line.is_none()}));
    if let Some(ln) = nan_inf_coord_line {
        reasons.push(format!("Non-finite coordinate value (NAN/INF) detected at line {}", ln));
    }

    checks.push(json!({"name": "dxf_insunits_in_header_only", "passed": !insunits_outside_header}));
    if insunits_outside_header {
        reasons.push("$INSUNITS variable appeared outside HEADER section".to_string());
    }

    checks.push(json!({"name": "dxf_tables_no_illegal_gc65", "passed": illegal_tables_gc65_line.is_none()}));
    if let Some(ln) = illegal_tables_gc65_line {
        reasons.push(format!(
            "Illegal group code 65 inside non-VPORT TABLES record at line {}",
            ln
        ));
    }

    // 4. Dispatch by $ACADVER profile
    let profile_id = classify_profile(acadver.as_deref()).to_string();
    let mut effective_encoding = "unknown".to_string();
    let mut out_of_scope = false;

    match profile_id.as_str() {
        "DXF-PUNK-FAIL-CLOSED" => {
            if let Some(ref v) = acadver {
                let sole_failure = reasons.is_empty()
                    && checks
                        .iter()
                        .all(|c| c.get("passed").and_then(|x| x.as_bool()) == Some(true));
                out_of_scope = sole_failure;
                checks.push(
                    json!({"name": "dxf_acadver_supported", "passed": false, "measured": v}),
                );
                reasons.push(format!(
                    "Unknown/unsupported $ACADVER '{}' (DXF-PUNK-FAIL-CLOSED)",
                    v
                ));
            } else {
                checks.push(json!({"name": "dxf_acadver_present", "passed": false}));
                reasons.push("Missing $ACADVER in HEADER section (DXF-PUNK-FAIL-CLOSED)".to_string());
            }
        }
        "DXF-P0-LEGACY-ASCII" => {
            effective_encoding = dwgcodepage
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "ansi_1252".to_string());
            checks.push(json!({"name": "dxf_p0_no_utf8_bom", "passed": !has_utf8_bom}));
            if has_utf8_bom {
                reasons.push("UTF-8 BOM rejected in DXF-P0-LEGACY-ASCII profile".to_string());
            }
            let p0_ascii_ok = !body.iter().any(|&b| b >= 0x80);
            checks.push(json!({"name": "dxf_p0_strict_ascii", "passed": p0_ascii_ok}));
            if !p0_ascii_ok {
                reasons.push("Non-ASCII byte (>= 0x80) rejected in DXF-P0-LEGACY-ASCII profile".to_string());
            }
            if !insunits_present {
                advisories.push("$INSUNITS absent (advisory for legacy DXF-P0)".to_string());
            }
        }
        "DXF-P1-CODEPAGE" => {
            let cp = dwgcodepage
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("ANSI_1252");
            let decl = classify_dwgcodepage(dwgcodepage.as_deref());
            let is_cp932 = decl == CodepageDecl::Cp932;
            effective_encoding = if is_cp932 {
                "cp932".to_string()
            } else {
                cp.to_ascii_lowercase()
            };

            checks.push(json!({"name": "dxf_p1_no_utf8_bom", "passed": !has_utf8_bom}));
            if has_utf8_bom {
                reasons.push("UTF-8 BOM rejected in DXF-P1-CODEPAGE profile".to_string());
            }

            checks.push(json!({"name": "dxf_p1_dwgcodepage_recognized", "passed": decl != CodepageDecl::Unrecognized}));
            if decl == CodepageDecl::Unrecognized {
                reasons.push(format!(
                    "Unrecognized $DWGCODEPAGE value '{}' (non-ASCII or an inexact CP932-family name)",
                    cp
                ));
            } else if decl == CodepageDecl::Absent {
                advisories.push(
                    "$DWGCODEPAGE absent: encoding undeclared; CP932 byte validation not run, symbol names decoded as CP932"
                        .to_string(),
                );
            }

            if is_cp932 {
                let cp932_res = validate_cp932_bytes(body);
                checks.push(json!({"name": "dxf_p1_cp932_valid_bytes", "passed": cp932_res.is_ok()}));
                if let Err(off) = cp932_res {
                    reasons.push(format!(
                        "Invalid CP932 byte sequence at offset {} under declared $DWGCODEPAGE={}",
                        off, cp
                    ));
                }
            }

            // Per-line UTF-8 mis-encoding guard: runs for ALL DXF-P1-CODEPAGE files (AC1009..AC1018),
            // even when $DWGCODEPAGE is absent (e.g., AutoCAD R12 exports). Catches both pure-UTF-8
            // and mixed CP932+UTF-8 files while avoiding false positives on short 3-byte ambiguous sequences.
            if !non_ascii_val_lines.is_empty() {
                let mut all_strict_utf8 = true;
                let mut any_line_utf8_jp = false;
                let mut total_cjk = 0usize;
                for &(_, b) in &non_ascii_val_lines {
                    match std::str::from_utf8(b) {
                        Ok(s) => {
                            let c = count_utf8_cjk_chars(s);
                            total_cjk += c;
                            if c >= 2 {
                                any_line_utf8_jp = true;
                            }
                        }
                        Err(_) => {
                            all_strict_utf8 = false;
                        }
                    }
                }
                let utf8_mismatch = any_line_utf8_jp || (all_strict_utf8 && total_cjk >= 2);
                checks.push(json!({
                    "name": "dxf_p1_no_utf8_codepage_mismatch",
                    "passed": !utf8_mismatch
                }));
                if utf8_mismatch {
                    reasons.push(format!(
                        "UTF-8 multi-byte Japanese payload detected under legacy $ACADVER={} / $DWGCODEPAGE={} (may cause mojibake/AUDIT errors in AutoCAD)",
                        acadver.as_deref().unwrap_or("?"),
                        cp
                    ));
                }
            }

            if !insunits_present {
                advisories
                    .push("$INSUNITS absent (advisory warning, non-fatal for DXF-P1 / R12)".to_string());
            }
        }
        "DXF-P2-UTF8" => {
            effective_encoding = "utf-8".to_string();
            let utf8_ok = std::str::from_utf8(body).is_ok();
            checks.push(json!({"name": "dxf_p2_strict_utf8", "passed": utf8_ok}));
            if !utf8_ok {
                reasons.push(format!(
                    "Non-UTF-8 byte sequence detected under {} (DXF-P2-UTF8 requires strict UTF-8)",
                    acadver.as_deref().unwrap_or("AC1021+")
                ));
            }
            if !insunits_present {
                advisories.push("$INSUNITS absent (advisory)".to_string());
            }
        }
        _ => {}
    }

    // 5. CP932/UTF-8-aware symbol table name validation (dxf_valid_symbol_names)
    if matches!(
        profile_id.as_str(),
        "DXF-P0-LEGACY-ASCII" | "DXF-P1-CODEPAGE" | "DXF-P2-UTF8"
    ) {
        let sym_cp = resolve_symbol_codepage(&profile_id, dwgcodepage.as_deref());
        let r12_strict = is_r12_strict_symbol_rules(&profile_id, acadver.as_deref());
        let reason_code = if profile_id == "DXF-P2-UTF8" {
            "DXF_INVALID_SYMBOL_NAME_P2"
        } else {
            "DXF_INVALID_SYMBOL_NAME_P1"
        };
        let mut first_violation: Option<(usize, String, String)> = None;
        let mut violation_count = 0usize;
        for (line_no, ns, val_b) in &symbol_occurrences {
            if let Err(detail) = check_symbol_name_bytes(ns, val_b, sym_cp, r12_strict) {
                violation_count += 1;
                if first_violation.is_none() {
                    first_violation = Some((*line_no, ns.clone(), detail));
                }
            }
        }
        let sym_ok = violation_count == 0;
        checks.push(json!({"name": "dxf_valid_symbol_names", "passed": sym_ok}));
        if let Some((ln, ns, detail)) = first_violation {
            reasons.push(format!(
                "{}: invalid {} symbol name at line {} ({}; total {} violation(s))",
                reason_code, ns, ln, detail, violation_count
            ));
        }
    }

    DxfValidationResult {
        profile_id,
        acadver,
        dwgcodepage,
        effective_encoding,
        insunits_present,
        advisories,
        checks,
        reasons,
        out_of_scope,
    }
}
