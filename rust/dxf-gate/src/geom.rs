//! Gate 1 (Ingress) Pre-LLM quarantine & geometry precheck (`yamrail.geom_precheck.v1`).
//! 100% Golden Parity with `python/geom_precheck.py`.

use crate::dxf_profile::validate_dxf_by_version_profile;
use crate::pathguard::{hostile_reason, paths_alias, read_capped, write_atomic, MAX_INPUT_BYTES, MAX_JSON_BYTES};
use crate::strict_json::{sha256_hex, strict_parse_json};
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;

pub const GEOM_PRECHECK_SCHEMA: &str = "yamrail.geom_precheck.v1";

fn detect_kind(path: &Path, kind: &str) -> String {
    if kind != "auto" {
        return kind.to_string();
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("json") => "json".to_string(),
        Some("step" | "stp") => "step".to_string(),
        Some("dxf") => "dxf".to_string(),
        Some("stl") => "stl".to_string(),
        Some("jww") => "jww".to_string(),
        _ => "text".to_string(),
    }
}

fn check_text_hygiene(
    raw: &[u8],
    checks: &mut Vec<Value>,
    reasons: &mut Vec<String>,
) -> Option<String> {
    let has_nul = raw.contains(&0u8);
    checks.push(json!({"name": "no_nul_bytes", "passed": !has_nul}));
    if has_nul {
        reasons.push("NUL byte (0x00) detected in text/CAD payload".to_string());
    }

    let text = match std::str::from_utf8(raw) {
        Ok(s) => {
            checks.push(json!({"name": "strict_utf8", "passed": true}));
            s.to_string()
        }
        Err(e) => {
            checks.push(json!({"name": "strict_utf8", "passed": false}));
            reasons.push(format!(
                "Invalid UTF-8 (possible Shift-JIS/binary corruption): {}",
                e
            ));
            return None;
        }
    };

    let has_cr = text.contains('\r');
    checks.push(json!({"name": "lf_only_no_crlf", "passed": !has_cr}));
    if has_cr {
        reasons.push("CR/CRLF line ending detected (LF-only required)".to_string());
    }

    let bad_ctrl = text.bytes().find(|&b| {
        (b <= 0x08) || b == 0x0b || b == 0x0c || (0x0e..=0x1f).contains(&b) || b == 0x7f
    });
    checks.push(json!({"name": "no_control_chars", "passed": bad_ctrl.is_none()}));
    if let Some(b) = bad_ctrl {
        reasons.push(format!("Disallowed ASCII control char 0x{:02x} detected", b));
    }

    Some(text)
}

pub fn run_geom_precheck(input_path: &Path, kind: &str, json_out: Option<&Path>) -> i32 {
    let t_start = Utc::now().to_rfc3339();
    let norm_path = input_path.to_string_lossy().replace('\\', "/");

    let raw = match read_capped(input_path, MAX_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            let e = e.describe();
            let t_end = Utc::now().to_rfc3339();
            let rec = json!({
                "schema": GEOM_PRECHECK_SCHEMA,
                "gate_stage": "GATE_1_INGRESS_GEOM",
                "input_path": norm_path,
                "input_kind": kind,
                "input_bytes": 0,
                "input_sha256": Value::Null,
                "geom_precheck_status": "ERROR",
                "verdict": "INCONCLUSIVE",
                "exit_code": 12,
                "violated_rule": "INPUT_UNREADABLE",
                "retryable": false,
                "checks": [{"name": "file_readable", "passed": false}],
                "reasons": [format!("Input unreadable: {}", e)],
                "time_anchor": {"retrieval_time": t_start, "execution_time": t_start, "receipt_time": t_end},
                "authority_effect": "NONE",
                "canonical_effect": "NONE",
                "human_gate": "NOT_EXECUTED",
                "external_effect_allowed": false
            });
            return finish_geom(rec, 12, input_path, json_out);
        }
    };

    let input_sha256 = sha256_hex(&raw);
    let eff_kind = detect_kind(input_path, kind);
    let mut checks: Vec<Value> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut dxf_profile_json: Option<Value> = None;
    let mut out_of_scope = false;

    if raw.is_empty() {
        checks.push(json!({"name": "non_empty_file", "passed": false}));
        reasons.push("Input file is 0 bytes".to_string());
    } else {
        checks.push(json!({"name": "non_empty_file", "passed": true}));
        match eff_kind.as_str() {
            "dxf" => {
                let dxf_res = validate_dxf_by_version_profile(&raw);
                checks.extend(dxf_res.checks.iter().cloned());
                reasons.extend(dxf_res.reasons.iter().cloned());
                out_of_scope = dxf_res.out_of_scope;
                dxf_profile_json = Some(dxf_res.to_profile_json());
            }
            "jww" => {
                let has_sig = raw.starts_with(b"JwwData.");
                checks.push(json!({"name": "jww_signature", "passed": has_sig}));
                if !has_sig {
                    reasons.push("Missing JWW binary signature 'JwwData.'".to_string());
                }
            }
            "stl" => {
                let trimmed = raw
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .map(|i| &raw[i..])
                    .unwrap_or(&raw);
                let is_ascii = trimmed.starts_with(b"solid")
                    && raw.windows(12).any(|w| w == b"facet normal")
                    && raw.windows(8).any(|w| w == b"endsolid");
                if is_ascii {
                    if let Some(txt) = check_text_hygiene(&raw, &mut checks, &mut reasons) {
                        let ok = txt.contains("facet normal") && txt.contains("endsolid");
                        checks.push(json!({"name": "stl_ascii_structure", "passed": ok}));
                        if !ok {
                            reasons.push("ASCII STL missing facet normal / endsolid".to_string());
                        }
                    }
                } else if raw.len() < 84 {
                    checks.push(json!({"name": "stl_binary_size", "passed": false}));
                    reasons.push("Binary STL smaller than 84-byte header".to_string());
                } else {
                    let n_tri = u32::from_le_bytes([raw[80], raw[81], raw[82], raw[83]]) as usize;
                    let expected = 84usize.saturating_add(50usize.saturating_mul(n_tri));
                    let ok = n_tri >= 1 && raw.len() == expected;
                    checks.push(
                        json!({"name": "stl_binary_size", "passed": ok, "triangles": n_tri}),
                    );
                    if !ok {
                        reasons.push(format!(
                            "Binary STL invalid triangle count/size (n_tri={}, bytes={}, expected={})",
                            n_tri,
                            raw.len(),
                            expected
                        ));
                    }
                }
            }
            _ => {
                if let Some(txt) = check_text_hygiene(&raw, &mut checks, &mut reasons) {
                    if eff_kind == "json" && raw.len() as u64 > MAX_JSON_BYTES {
                        checks.push(json!({"name": "strict_json_parse", "passed": false}));
                        reasons.push(format!(
                            "Strict JSON validation failed: JSON input exceeds the {} byte limit",
                            MAX_JSON_BYTES
                        ));
                    } else if eff_kind == "json" {
                        match strict_parse_json(&txt) {
                            Ok(_) => checks.push(json!({"name": "strict_json_parse", "passed": true})),
                            Err(e) => {
                                checks.push(json!({"name": "strict_json_parse", "passed": false}));
                                reasons.push(format!("Strict JSON validation failed: {}", e));
                            }
                        }
                    } else if eff_kind == "step" {
                        let up = txt.to_ascii_uppercase();
                        let has_hdr =
                            up.contains("ISO-10303-21;") && up.contains("END-ISO-10303-21;");
                        let has_unit = up.contains("SI_UNIT")
                            || up.contains("LENGTH_UNIT")
                            || up.contains("CONVERSION_BASED_UNIT");
                        let has_solid =
                            up.contains("MANIFOLD_SOLID_BREP") || up.contains("CLOSED_SHELL");
                        let open_only = up.contains("OPEN_SHELL") && !has_solid;
                        checks.push(json!({"name": "step_iso_framing", "passed": has_hdr}));
                        checks.push(json!({"name": "step_unit_present", "passed": has_unit}));
                        checks.push(
                            json!({"name": "step_manifold_solid", "passed": has_solid && !open_only}),
                        );
                        if !has_hdr {
                            reasons.push("STEP missing ISO-10303-21 header/footer".to_string());
                        }
                        if !has_unit {
                            reasons.push("STEP missing unit declaration (SI_UNIT/LENGTH_UNIT/CONVERSION_BASED_UNIT)".to_string());
                        }
                        if !has_solid || open_only {
                            reasons.push(
                                "STEP missing MANIFOLD_SOLID_BREP/CLOSED_SHELL (possible non-manifold / open shell)"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        }
    }

    let passed = reasons.is_empty()
        && checks
            .iter()
            .all(|c| c.get("passed").and_then(|v| v.as_bool()) == Some(true));
    let (status, verdict, exit_code, violated_rule, retryable) = if passed {
        ("PASS", "ACCEPT", 0, Value::Null, false)
    } else if out_of_scope {
        ("OUT_OF_SCOPE", "OUT_OF_SCOPE", 11, json!("GATE_1_DXF_UNKNOWN_ACADVER"), true)
    } else {
        ("REJECT", "REJECT", 10, json!("GATE_1_QUARANTINE_REJECT"), true)
    };
    let t_end = Utc::now().to_rfc3339();
    let mut rec = json!({
        "schema": GEOM_PRECHECK_SCHEMA,
        "gate_stage": "GATE_1_INGRESS_GEOM",
        "input_path": norm_path,
        "input_kind": eff_kind,
        "input_bytes": raw.len(),
        "input_sha256": input_sha256,
        "geom_precheck_status": status,
        "verdict": verdict,
        "exit_code": exit_code,
        "violated_rule": violated_rule,
        "retryable": retryable,
        "checks": checks,
        "reasons": reasons,
        "time_anchor": {"retrieval_time": t_start, "execution_time": t_start, "receipt_time": t_end},
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": false
    });
    if let Some(dp) = dxf_profile_json {
        rec["dxf_profile"] = dp;
    }

    finish_geom(rec, exit_code, input_path, json_out)
}

/// Apply the `--json-out` guards (hostile path -> 13, collision / write failure -> 12 unless a
/// worse code already stands), print the record and return the exit code. Used for every outcome,
/// including an unreadable input, so the precedence is the same in all paths.
fn finish_geom(mut rec: Value, exit_code: i32, input_path: &Path, json_out: Option<&Path>) -> i32 {
    let mut final_rc = exit_code;
    if let Some(out_p) = json_out {
        let mut hostile = false;
        let mut note: Option<(&'static str, &'static str, String)> = None;
        if let Some(why) = hostile_reason(out_p) {
            hostile = true;
            note = Some(("GEOM_OUT_HOSTILE_PATH", "json_out_safe_path", format!("--json-out refused: {}", why)));
        } else if paths_alias(out_p, input_path) {
            note = Some((
                "JSON_OUT_COLLISION",
                "json_out_no_collision",
                "--json-out must not alias the input file (same path, hard link, symlink or junction)".to_string(),
            ));
        } else {
            let rendered = serde_json::to_string_pretty(&rec).unwrap_or_default();
            if let Err(e) = write_atomic(out_p, format!("{}\n", rendered).as_bytes()) {
                note = Some(("JSON_OUT_WRITE_FAILED", "json_out_written", format!("--json-out receipt could not be written: {}", e)));
            }
        }
        if let Some((rule, check, reason)) = note {
            eprintln!("[ERROR] {}", reason);
            if let Some(arr) = rec.get_mut("checks").and_then(|v| v.as_array_mut()) {
                arr.push(json!({"name": check, "passed": false}));
            }
            if let Some(arr) = rec.get_mut("reasons").and_then(|v| v.as_array_mut()) {
                arr.push(json!(reason));
            }
            if hostile {
                rec["geom_precheck_status"] = json!("ERROR");
                rec["verdict"] = json!("SECURITY_VIOLATION");
                rec["exit_code"] = json!(13);
                rec["violated_rule"] = json!(rule);
                rec["retryable"] = json!(false);
                final_rc = 13;
            } else if final_rc == 0 {
                rec["geom_precheck_status"] = json!("ERROR");
                rec["verdict"] = json!("INCONCLUSIVE");
                rec["exit_code"] = json!(12);
                rec["violated_rule"] = json!(rule);
                rec["retryable"] = json!(true);
                final_rc = 12;
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
    final_rc
}
