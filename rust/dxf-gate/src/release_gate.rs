//! Shared-Index Bit Plumbing release gate and deterministic DXF repair-release verifier.
//!
//! Pure `std` implementation (`#![forbid(unsafe_code)]`-compatible) matching
//! `python/cad_repair_release.py` bit-for-bit across all 4 formats x 1,024 states (4,096 states).

use std::fs;
use std::path::Path;

use crate::dxf_repair;
use crate::pathguard::{hostile_reason, paths_alias, read_capped, write_atomic, MAX_INPUT_BYTES};
use crate::strict_json::sha256_hex;

pub const SCHEMA: &str = "yr.cad_repair_release.v1";

pub const FMT_DXF: i32 = 0;
pub const FMT_SFC: i32 = 1;
pub const FMT_P21: i32 = 2;
pub const FMT_JWW: i32 = 3;
pub const FMT_UNKNOWN: i32 = -1;

// Explicit 10-bit deterministic gate vector (identical to python/cad_repair_release.py)
pub const BIT_FORMAT_VALID: u16 = 1 << 0; // 0x001
pub const BIT_PATH_SAFE: u16 = 1 << 1; // 0x002
pub const BIT_ALIAS_FREE: u16 = 1 << 2; // 0x004
pub const BIT_INPUT_READABLE: u16 = 1 << 3; // 0x008
pub const BIT_STAGE1_CLEAN: u16 = 1 << 4; // 0x010
pub const BIT_CDR_APPLIED: u16 = 1 << 5; // 0x020
pub const BIT_WITHHELD_ZERO: u16 = 1 << 6; // 0x040
pub const BIT_DECIMAL_INVARIANT: u16 = 1 << 7; // 0x080
pub const BIT_ENCODING_STRICT: u16 = 1 << 8; // 0x100
pub const BIT_INPUT_SHA256_INTACT: u16 = 1 << 9; // 0x200

pub const IO_PREREQ_MASK: u16 = BIT_FORMAT_VALID | BIT_ALIAS_FREE | BIT_INPUT_READABLE;
pub const COMMON_RELEASE_MASK: u16 = 0x3FF;

pub const FORMAT_REQUIRED_MASKS: [u16; 4] = [
    COMMON_RELEASE_MASK, // 0 = DXF
    COMMON_RELEASE_MASK, // 1 = SFC
    COMMON_RELEASE_MASK, // 2 = P21
    COMMON_RELEASE_MASK, // 3 = JWW
];

pub const JWW_HOLD_BASE_MASK: u16 = BIT_FORMAT_VALID
    | BIT_PATH_SAFE
    | BIT_ALIAS_FREE
    | BIT_INPUT_READABLE
    | BIT_STAGE1_CLEAN
    | BIT_ENCODING_STRICT
    | BIT_INPUT_SHA256_INTACT;

/// Single shared-index bitwise containment evaluator matching `python/cad_repair_release.py`.
/// Precedence: 13 (SECURITY_VIOLATION) > 12 (ERROR) > 0 (OPEN_READY) > 11 (HOLD_MANUAL_REVIEW) > 10 (REJECT).
#[inline]
pub fn evaluate_release_gate(
    format_id: i32,
    observed_mask: u16,
    stage1_out_of_scope: bool,
) -> (i32, &'static str, u16) {
    let valid_fmt = (0..4).contains(&format_id);
    let required_mask = if valid_fmt {
        FORMAT_REQUIRED_MASKS[format_id as usize]
    } else {
        COMMON_RELEASE_MASK
    };

    if (observed_mask & BIT_PATH_SAFE) == 0 {
        return (13, "SECURITY_VIOLATION", required_mask);
    }

    if (observed_mask & IO_PREREQ_MASK) != IO_PREREQ_MASK || !valid_fmt {
        return (12, "ERROR", required_mask);
    }

    if (observed_mask & required_mask) == required_mask {
        return (0, "OPEN_READY", required_mask);
    }

    if stage1_out_of_scope {
        return (11, "HOLD_MANUAL_REVIEW", required_mask);
    }

    if format_id == FMT_JWW
        && (observed_mask & JWW_HOLD_BASE_MASK) == JWW_HOLD_BASE_MASK
        && (observed_mask & BIT_WITHHELD_ZERO) == 0
    {
        return (11, "HOLD_MANUAL_REVIEW", required_mask);
    }

    (10, "REJECT", required_mask)
}

pub fn parse_format_id(s: &str) -> i32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "0" | "dxf" => FMT_DXF,
        "1" | "sfc" => FMT_SFC,
        "2" | "p21" => FMT_P21,
        "3" | "jww" => FMT_JWW,
        _ => FMT_UNKNOWN,
    }
}

pub fn parse_mask_u16(s: &str) -> Result<u16, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        t.parse::<u16>().map_err(|e| e.to_string())
    }
}

/// Exact fixed-point decimal parser (scale = 10^9) to sum DXF coordinate/dimension values
/// without IEEE-754 binary floating-point rounding drift.
fn parse_fixed_decimal_1e9(raw: &[u8]) -> Option<i128> {
    let s = std::str::from_utf8(raw).ok()?.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() || rest.contains(['e', 'E']) {
        // Fallback for scientific notation: parse via f64 only if finite
        let v: f64 = s.parse().ok()?;
        if !v.is_finite() {
            return None;
        }
        return Some((v * 1_000_000_000.0).round() as i128);
    }
    let mut parts = rest.split('.');
    let int_part = parts.next()?;
    let frac_part = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return None;
    }
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let iv: i128 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().ok()?
    };
    let mut fv: i128 = 0;
    let mut scale: i128 = 1_000_000_000;
    for b in frac_part.bytes().take(9) {
        scale /= 10;
        fv += i128::from(b - b'0') * scale;
    }
    let mag = iv.checked_mul(1_000_000_000)?.checked_add(fv)?;
    Some(if neg { -mag } else { mag })
}

fn is_dxf_geom_entity(name: &[u8]) -> bool {
    matches!(
        name,
        b"LINE"
            | b"CIRCLE"
            | b"ARC"
            | b"LWPOLYLINE"
            | b"POLYLINE"
            | b"DIMENSION"
            | b"TEXT"
            | b"MTEXT"
            | b"INSERT"
            | b"SPLINE"
            | b"SOLID"
    )
}

/// Deterministic entity count and lossless fixed-point sum of DXF ENTITIES coordinate/dimension codes.
pub fn dxf_geometry_and_dim_metrics(raw: &[u8]) -> (usize, i128) {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    for (i, &b) in raw.iter().enumerate() {
        if b == b'\n' {
            let end = if i > start && raw[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(&raw[start..end]);
            start = i + 1;
        }
    }
    if start < raw.len() {
        let end = if raw[raw.len() - 1] == b'\r' {
            raw.len() - 1
        } else {
            raw.len()
        };
        lines.push(&raw[start..end]);
    }

    let mut entity_count = 0usize;
    let mut dim_sum: i128 = 0;
    let mut sec_open = false;
    let mut in_entities = false;
    let mut i = 0usize;

    while i + 1 < lines.len() {
        let code_s = match std::str::from_utf8(lines[i]) {
            Ok(s) => s.trim(),
            Err(_) => break,
        };
        let code: i32 = match code_s.parse() {
            Ok(c) => c,
            Err(_) => break,
        };
        let val_trim = lines[i + 1]
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .collect::<Vec<u8>>();
        let val_upper: Vec<u8> = val_trim
            .iter()
            .rev()
            .skip_while(|b| b.is_ascii_whitespace())
            .copied()
            .collect::<Vec<u8>>()
            .into_iter()
            .rev()
            .map(|b| b.to_ascii_uppercase())
            .collect();
        i += 2;

        if code == 0 {
            if val_upper == b"EOF" {
                break;
            } else if val_upper == b"SECTION" {
                sec_open = true;
                in_entities = false;
            } else if val_upper == b"ENDSEC" {
                sec_open = false;
                in_entities = false;
            } else if in_entities && is_dxf_geom_entity(&val_upper) {
                entity_count += 1;
            }
        } else if code == 2 && sec_open {
            sec_open = false;
            in_entities = val_upper == b"ENTITIES";
        } else if in_entities
            && matches!(code, 10 | 20 | 30 | 11 | 21 | 31 | 40 | 41 | 42)
        {
            if let Some(v) = parse_fixed_decimal_1e9(&val_upper) {
                dim_sum = dim_sum.saturating_add(v);
            }
        }
    }
    (entity_count, dim_sum)
}

/// CLI handler for `dxf-gate release-gate-eval`.
pub fn run_release_gate_eval_cli(
    format: &str,
    observed_mask_str: &str,
    stage1_out_of_scope: bool,
    dump_matrix: bool,
) -> i32 {
    if dump_matrix {
        for fmt_id in 0..4i32 {
            for mask in 0u16..(1u16 << 10) {
                let (code, status, _) = evaluate_release_gate(fmt_id, mask, false);
                println!("{},{},{},{}", fmt_id, mask, code, status);
            }
        }
        return 0;
    }

    let fmt_id = parse_format_id(format);
    let mask = match parse_mask_u16(observed_mask_str) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("invalid --observed-mask: {}", e);
            return 12;
        }
    };
    let (code, status, req) = evaluate_release_gate(fmt_id, mask, stage1_out_of_scope);
    let missing = req & !mask;
    println!(
        "{{\"schema\":\"{}\",\"format_id\":{},\"required_mask_hex\":\"0x{:03x}\",\"observed_mask_hex\":\"0x{:03x}\",\"missing_mask_hex\":\"0x{:03x}\",\"containment_passed\":{},\"release_status\":\"{}\",\"exit_code\":{}}}",
        SCHEMA,
        fmt_id,
        req,
        mask,
        missing,
        (mask & req) == req,
        status,
        code
    );
    code
}

/// CLI handler for `dxf-gate repair-release` (DXF non-destructive repair + bit-plumbing release).
pub fn run_repair_release_cli(
    input_file: &Path,
    out_dir: &Path,
    json_out: Option<&Path>,
) -> i32 {
    let mut observed: u16 = 0;

    let path_hostile = hostile_reason(out_dir).is_some()
        || json_out.and_then(hostile_reason).is_some();
    if !path_hostile {
        observed |= BIT_PATH_SAFE;
    }

    let is_dxf = input_file
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("dxf"))
        .unwrap_or(false);
    let format_id = if is_dxf { FMT_DXF } else { FMT_UNKNOWN };
    if is_dxf {
        observed |= BIT_FORMAT_VALID;
    }

    if (observed & (BIT_PATH_SAFE | BIT_FORMAT_VALID)) != (BIT_PATH_SAFE | BIT_FORMAT_VALID) {
        let (code, status, req) = evaluate_release_gate(format_id, observed, false);
        println!(
            "{{\"schema\":\"{}\",\"release_status\":\"{}\",\"exit_code\":{},\"required_mask_hex\":\"0x{:03x}\",\"observed_mask_hex\":\"0x{:03x}\"}}",
            SCHEMA, status, code, req, observed
        );
        return code;
    }

    let raw_in = match read_capped(input_file, MAX_INPUT_BYTES) {
        Ok(b) => {
            observed |= BIT_INPUT_READABLE;
            b
        }
        Err(_) => {
            let (code, status, req) = evaluate_release_gate(format_id, observed, false);
            println!(
                "{{\"schema\":\"{}\",\"release_status\":\"{}\",\"exit_code\":{},\"required_mask_hex\":\"0x{:03x}\",\"observed_mask_hex\":\"0x{:03x}\"}}",
                SCHEMA, status, code, req, observed
            );
            return code;
        }
    };

    let in_sha_before = sha256_hex(&raw_in);
    if fs::create_dir_all(out_dir).is_err() {
        return 12;
    }
    let stem = input_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("drawing");
    let target_path = out_dir.join(format!("{}.repaired.dxf", stem));

    let alias_bad = paths_alias(input_file, &target_path)
        || json_out
            .map(|j| paths_alias(input_file, j) || paths_alias(&target_path, j))
            .unwrap_or(false);
    if !alias_bad {
        observed |= BIT_ALIAS_FREE;
    } else {
        let (code, status, _) = evaluate_release_gate(format_id, observed, false);
        println!(
            "{{\"schema\":\"{}\",\"release_status\":\"{}\",\"exit_code\":{},\"reason\":\"OUTPUT_ALIAS_COLLISION\"}}",
            SCHEMA, status, code
        );
        return code;
    }

    let (ent_before, sum_before) = dxf_geometry_and_dim_metrics(&raw_in);
    let repair_code = dxf_repair::run_repair_cli(input_file, &target_path, None);
    let mut output_sha = String::new();
    let mut ent_after = 0usize;
    let mut sum_delta: i128 = -1;

    if repair_code == 0 {
        observed |= BIT_STAGE1_CLEAN | BIT_ENCODING_STRICT | BIT_CDR_APPLIED | BIT_WITHHELD_ZERO;
        if let Ok(raw_out) = read_capped(&target_path, MAX_INPUT_BYTES) {
            let (ea, sa) = dxf_geometry_and_dim_metrics(&raw_out);
            ent_after = ea;
            sum_delta = sa - sum_before;
            if ent_before == ent_after && sum_delta == 0 {
                observed |= BIT_DECIMAL_INVARIANT;
                output_sha = sha256_hex(&raw_out);
            }
        }
    }

    if let Ok(raw_in_after) = read_capped(input_file, MAX_INPUT_BYTES) {
        if sha256_hex(&raw_in_after) == in_sha_before {
            observed |= BIT_INPUT_SHA256_INTACT;
        }
    }

    let (code, status, req) = evaluate_release_gate(format_id, observed, false);
    if code != 0 {
        let _ = fs::remove_file(&target_path);
    }

    let rec_json = format!(
        "{{\n  \"schema\": \"{}\",\n  \"format\": \"dxf\",\n  \"input_sha256\": \"{}\",\n  \"output_sha256\": \"{}\",\n  \"input_preserved_untouched\": {},\n  \"entity_count_before\": {},\n  \"entity_count_after\": {},\n  \"fixed_decimal_1e9_delta\": {},\n  \"bit_plumbing\": {{\n    \"format_id\": {},\n    \"required_mask_hex\": \"0x{:03x}\",\n    \"observed_mask_hex\": \"0x{:03x}\",\n    \"missing_mask_hex\": \"0x{:03x}\",\n    \"containment_passed\": {}\n  }},\n  \"release_status\": \"{}\",\n  \"exit_code\": {}\n}}\n",
        SCHEMA,
        in_sha_before,
        output_sha,
        (observed & BIT_INPUT_SHA256_INTACT) != 0,
        ent_before,
        ent_after,
        sum_delta,
        format_id,
        req,
        observed,
        req & !observed,
        (observed & req) == req,
        status,
        code
    );

    if let Some(jp) = json_out {
        let _ = write_atomic(jp, rec_json.as_bytes());
    }
    print!("{}", rec_json);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_4096_state_bitmask_table_parity() {
        assert_eq!(COMMON_RELEASE_MASK, 0x3FF);
        for fmt_id in [FMT_DXF, FMT_SFC, FMT_P21, FMT_JWW] {
            let req = FORMAT_REQUIRED_MASKS[fmt_id as usize];
            for mask in 0u16..(1u16 << 10) {
                let (code, status, ret_req) = evaluate_release_gate(fmt_id, mask, false);
                assert_eq!(ret_req, req);

                let expected = if (mask & BIT_PATH_SAFE) == 0 {
                    (13, "SECURITY_VIOLATION")
                } else if (mask & IO_PREREQ_MASK) != IO_PREREQ_MASK {
                    (12, "ERROR")
                } else if (mask & req) == req {
                    (0, "OPEN_READY")
                } else if fmt_id == FMT_JWW
                    && (mask & JWW_HOLD_BASE_MASK) == JWW_HOLD_BASE_MASK
                    && (mask & BIT_WITHHELD_ZERO) == 0
                {
                    (11, "HOLD_MANUAL_REVIEW")
                } else {
                    (10, "REJECT")
                };
                assert_eq!((code, status), expected, "fmt={} mask=0x{:03x}", fmt_id, mask);
            }
        }

        let base_ok = BIT_PATH_SAFE | IO_PREREQ_MASK | BIT_INPUT_SHA256_INTACT;
        assert_eq!(
            evaluate_release_gate(FMT_JWW, base_ok, true),
            (11, "HOLD_MANUAL_REVIEW", 0x3FF)
        );
    }

    #[test]
    fn dxf_fixed_decimal_metrics_zero_drift() {
        let sample = b"0\r\nSECTION\r\n2\r\nENTITIES\r\n0\r\nLINE\r\n8\r\n0\r\n10\r\n0.1\r\n20\r\n0.2\r\n11\r\n0.3\r\n21\r\n100.25\r\n0\r\nDIMENSION\r\n8\r\n0\r\n42\r\n250.50\r\n0\r\nENDSEC\r\n0\r\nEOF\r\n";
        let (ents, sum) = dxf_geometry_and_dim_metrics(sample);
        assert_eq!(ents, 2);
        // 0.1 + 0.2 + 0.3 + 100.25 + 250.50 = 351.35 exactly
        assert_eq!(sum, 351_350_000_000i128);
    }
}
