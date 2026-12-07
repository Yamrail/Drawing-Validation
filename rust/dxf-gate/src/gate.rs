//! Gate 2 (Pravda Screen v0.5 HOLD lock) + Gate 3 (`sieve.gate.v1` egress gate).
//! Behavioural parity with the Python reference `python/sieve_gate.py`.

use crate::pathguard::{
    hostile_reason, paths_alias, read_capped, write_atomic, MAX_ARTIFACT_BYTES, MAX_INPUT_BYTES,
    MAX_RECEIPT_BYTES,
};
use crate::process_job::run_subprocess_isolated;
use crate::strict_json::{
    redact_key_id, redact_reasons, scan_bytes_for_leaks, scan_json_value_for_leaks,
    scan_text_uescapes_for_leaks, sha256_hex, strict_parse_json,
};
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const SIEVE_SCHEMA: &str = "sieve.gate.v1";
const MAX_TIMEOUT_SEC: u64 = 300;
const LEGACY_HOLD_EXIT_CODE: i32 = 78;

const DEFAULT_FORBIDDEN_KEYS: [&str; 3] = [
    "BLIND_REFERENCE_KEY",
    "HELD_OUT_ANSWER_KEY",
    "PRIVATE_EVAL_SECRET",
];

pub struct GateArgs {
    pub gate_id: String,
    pub source_skill: String,
    pub source_commit: String,
    pub adapter: String,
    pub timeout_sec: i64,
    pub evidence_artifacts: Vec<PathBuf>,
    pub forbidden_keys: Vec<String>,
    pub geom_receipt: Option<PathBuf>,
    pub input_file: Option<PathBuf>,
    pub pre_gate_receipt: Option<PathBuf>,
    pub human_override_token: Option<String>,
    pub parent_receipts: Vec<PathBuf>,
    pub json_out: Option<PathBuf>,
    pub child_cmd: Vec<String>,
}

fn exit_code_for(verdict: &str) -> i32 {
    match verdict {
        "ACCEPT" => 0,
        "REJECT" => 10,
        "OUT_OF_SCOPE" => 11,
        "INCONCLUSIVE" => 12,
        "SECURITY_VIOLATION" => 13,
        _ => 12,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn atomic_write_json(target: &Path, val: &Value) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(val)
        .map_err(|e| format!("JSON serialize failed: {}", e))?
        + "\n";
    write_atomic(target, rendered.as_bytes())
}

/// Receipt / control file: regular file, bounded size.
fn read_receipt(p: &Path) -> Option<Vec<u8>> {
    read_capped(p, MAX_RECEIPT_BYTES).ok()
}

fn is_blank(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// Trim exactly the ASCII whitespace set shared with the Python reference.
fn ascii_trim(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}'))
}

/// DEF-B02: Bind Gate 1 + Gate 2 + Gate 3 (verdict & artifact hashes) into chain_sha256.
fn bind_chain(
    chain_map: &mut Map<String, Value>,
    verdict: &str,
    exit_code: i32,
    evidence_artifacts: &[Value],
) {
    let art_hashes: Vec<String> = evidence_artifacts
        .iter()
        .filter_map(|a| a.get("sha256").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    chain_map.remove("chain_sha256");
    let mut chain_payload = chain_map.clone();
    chain_payload.insert("gate_3_verdict".to_string(), json!(verdict));
    chain_payload.insert("gate_3_exit_code".to_string(), json!(exit_code));
    chain_payload.insert("gate_3_artifact_sha256s".to_string(), json!(art_hashes));
    let chain_bytes = serde_json::to_vec(&Value::Object(chain_payload)).unwrap_or_default();
    chain_map.insert("chain_sha256".to_string(), json!(sha256_hex(&chain_bytes)));
}

#[allow(clippy::too_many_arguments)]
fn build_envelope(
    args: &GateArgs,
    gate_stage: &str,
    verdict: &str,
    violated_rule: Option<&str>,
    retryable: bool,
    checks: Vec<Value>,
    validity_bounds_checked: bool,
    evidence_artifacts: Vec<Value>,
    retrieval_time: &str,
    execution_time: &str,
    mono_start: Instant,
    child_exit_code: Option<i32>,
    reasons: Vec<String>,
    gate_chain_in: Option<Value>,
) -> Value {
    let receipt_time = Utc::now().to_rfc3339();
    let exit_code = exit_code_for(verdict);
    let mut chain_map = match gate_chain_in {
        Some(Value::Object(m)) => m,
        _ => {
            let mut m = Map::new();
            m.insert("gate_1_input_sha256".to_string(), Value::Null);
            m.insert("gate_1_geom_precheck_status".to_string(), json!("NOT_PROVIDED"));
            m.insert("gate_1_receipt_sha256".to_string(), Value::Null);
            m.insert("gate_2_pre_gate_status".to_string(), json!("UNINITIALIZED"));
            m.insert("gate_2_receipt_sha256".to_string(), Value::Null);
            m.insert("gate_2_override_fingerprint".to_string(), Value::Null);
            m
        }
    };
    bind_chain(&mut chain_map, verdict, exit_code, &evidence_artifacts);

    let elapsed_ms = (mono_start.elapsed().as_nanos() as f64) / 1_000_000.0;
    json!({
        "schema": SIEVE_SCHEMA,
        "gate_id": args.gate_id,
        "gate_stage": gate_stage,
        "source_skill": args.source_skill,
        "source_commit": args.source_commit,
        "adapter": args.adapter,
        "verdict": verdict,
        "exit_code": exit_code,
        "violated_rule": violated_rule,
        "retryable": retryable,
        "child_exit_code": child_exit_code,
        "checks": checks,
        "validity_bounds_checked": validity_bounds_checked,
        "evidence_artifacts": evidence_artifacts,
        "gate_chain": Value::Object(chain_map),
        "reasons": reasons,
        "time_anchor": {
            "retrieval_time": retrieval_time,
            "execution_time": execution_time,
            "receipt_time": receipt_time,
            "elapsed_monotonic_ms": (elapsed_ms * 1000.0).round() / 1000.0
        },
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": false
    })
}

fn check_cross_field_consistency(
    payload: &Map<String, Value>,
    checks: &mut Vec<Value>,
    reasons: &mut Vec<String>,
) -> Option<&'static str> {
    for field in ["verdict", "status"] {
        if let Some(val) = payload.get(field) {
            let Some(s) = val.as_str() else {
                checks.push(json!({"name": format!("consistent_{}", field), "threshold": "PASS|ACCEPT", "measured": "NON_STRING", "passed": false}));
                reasons.push(format!("Field '{}' must be a string", field));
                return Some("REJECT");
            };
            let up = ascii_trim(s).to_ascii_uppercase();
            if up != "ACCEPT" && up != "PASS" {
                checks.push(json!({"name": format!("consistent_{}", field), "threshold": "PASS|ACCEPT", "measured": up, "passed": false}));
                if up == "OUT_OF_SCOPE" {
                    reasons.push(format!("Field '{}' declared OUT_OF_SCOPE", field));
                    return Some("OUT_OF_SCOPE");
                }
                if up == "INCONCLUSIVE" || up == "HOLD" || up.is_empty() {
                    reasons.push(format!("Field '{}' declared non-conclusive '{}'", field, up));
                    return Some("INCONCLUSIVE");
                }
                reasons.push(format!("Field '{}' rejected with '{}'", field, up));
                return Some("REJECT");
            }
        }
    }
    if let Some(pval) = payload.get("passed") {
        if pval.as_bool() != Some(true) {
            checks.push(json!({"name": "consistent_passed", "threshold": true, "measured": pval, "passed": false}));
            reasons.push("Field 'passed' is not strict boolean true".to_string());
            return Some("REJECT");
        }
    }
    None
}

fn evaluate_adapter(
    adapter: &str,
    payload: &Map<String, Value>,
) -> (&'static str, Vec<Value>, bool, Vec<String>) {
    let mut checks = Vec::new();
    let mut reasons = Vec::new();

    for flag in ["degraded_mode", "probabilistic_fallback"] {
        if let Some(fval) = payload.get(flag) {
            let ok = fval.as_bool() == Some(false);
            checks.push(json!({"name": format!("no_{}", flag), "threshold": false, "measured": fval, "passed": ok}));
            if !ok {
                reasons.push(format!("Field '{}' must be strict boolean false when present", flag));
                return ("INCONCLUSIVE", checks, false, reasons);
            }
        }
    }

    let vb_ok = payload.get("validity_bounds_checked").and_then(|v| v.as_bool()) == Some(true);
    checks.push(json!({
        "name": "validity_bounds_checked",
        "threshold": true,
        "measured": payload.get("validity_bounds_checked").cloned().unwrap_or(Value::Null),
        "passed": vb_ok
    }));
    if !vb_ok {
        reasons.push("validity_bounds_checked must be explicitly boolean true".to_string());
        return ("OUT_OF_SCOPE", checks, false, reasons);
    }

    match adapter {
        "cfd-simulation-setup" => {
            let scope_ok = payload.get("scope_gate").and_then(|v| v.as_bool()) == Some(true);
            checks.push(json!({"name": "scope_gate", "threshold": true, "measured": payload.get("scope_gate").cloned().unwrap_or(Value::Null), "passed": scope_ok}));
            if !scope_ok {
                reasons.push("CFD scope_gate is false or missing (OOD)".to_string());
                return ("OUT_OF_SCOPE", checks, vb_ok, reasons);
            }
            let raw_v = payload.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
            let up = ascii_trim(raw_v).to_ascii_uppercase();
            let v_ok = up == "ACCEPT";
            checks.push(json!({"name": "cfd_validate_verdict", "threshold": "ACCEPT", "measured": up, "passed": v_ok}));
            if !v_ok {
                if up == "OUT_OF_SCOPE" {
                    reasons.push("CFD validator returned OUT_OF_SCOPE".to_string());
                    return ("OUT_OF_SCOPE", checks, vb_ok, reasons);
                }
                if up == "INCONCLUSIVE" || up == "HOLD" || up.is_empty() {
                    reasons.push(format!("CFD validator returned non-conclusive '{}'", up));
                    return ("INCONCLUSIVE", checks, vb_ok, reasons);
                }
                reasons.push(format!("CFD validator rejected run with '{}'", up));
                return ("REJECT", checks, vb_ok, reasons);
            }
        }
        "engineering-calc-report" => {
            let ms_opt = payload.get("ms").and_then(|v| v.as_f64());
            let ms_ok = matches!(ms_opt, Some(v) if v.is_finite() && v >= 0.0);
            checks.push(json!({"name": "margin_of_safety_ms", "threshold": ">= 0.0", "measured": payload.get("ms").cloned().unwrap_or(Value::Null), "passed": ms_ok}));
            let has_status = payload.contains_key("status") || payload.contains_key("verdict");
            checks.push(json!({"name": "calc_report_status_present", "threshold": true, "measured": has_status, "passed": has_status}));
            if !(ms_ok && has_status) {
                reasons.push("Calculation gate failed (ms < 0 or missing status)".to_string());
                return ("REJECT", checks, vb_ok, reasons);
            }
        }
        "cadsmith-text-to-cad" => {
            let is_valid = payload.get("is_valid").and_then(|v| v.as_bool()) == Some(true);
            let solids_ok = match payload.get("n_solids") {
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(v) => v >= 1,
                    None => n.as_u64().is_some(),
                },
                _ => false,
            };
            let hard_fail_ok = payload.get("hard_fail").and_then(|v| v.as_bool()) == Some(false);
            let passed_ok = payload.get("passed").and_then(|v| v.as_bool()) == Some(true);
            checks.push(json!({"name": "ocp_is_valid", "threshold": true, "measured": payload.get("is_valid").cloned().unwrap_or(Value::Null), "passed": is_valid}));
            checks.push(json!({"name": "n_solids", "threshold": ">= 1", "measured": payload.get("n_solids").cloned().unwrap_or(Value::Null), "passed": solids_ok}));
            checks.push(json!({"name": "hard_fail_absent", "threshold": false, "measured": payload.get("hard_fail").cloned().unwrap_or(json!("<MISSING>")), "passed": hard_fail_ok}));
            checks.push(json!({"name": "cad_passed", "threshold": true, "measured": payload.get("passed").cloned().unwrap_or(Value::Null), "passed": passed_ok}));
            if !(is_valid && solids_ok && hard_fail_ok && passed_ok) {
                reasons.push("CAD geometry gate failed".to_string());
                return ("REJECT", checks, vb_ok, reasons);
            }
        }
        "quick-fea" => {
            let eq_opt = payload.get("equilibrium_error_pct").and_then(|v| v.as_f64());
            let eq_ok = matches!(eq_opt, Some(v) if v.is_finite() && (0.0..1.0).contains(&v));
            let hand_ok = payload.get("hand_calc_ok").and_then(|v| v.as_bool()) == Some(true);
            let mesh_ok = payload.get("mesh_converged").and_then(|v| v.as_bool()) == Some(true);
            checks.push(json!({"name": "equilibrium_error_pct", "threshold": "< 1.0", "measured": payload.get("equilibrium_error_pct").cloned().unwrap_or(Value::Null), "passed": eq_ok}));
            checks.push(json!({"name": "hand_calc_crosscheck", "threshold": true, "measured": payload.get("hand_calc_ok").cloned().unwrap_or(Value::Null), "passed": hand_ok}));
            checks.push(json!({"name": "mesh_convergence", "threshold": true, "measured": payload.get("mesh_converged").cloned().unwrap_or(Value::Null), "passed": mesh_ok}));
            if !(eq_ok && hand_ok && mesh_ok) {
                reasons.push("Quick-FEA gate failed".to_string());
                return ("REJECT", checks, vb_ok, reasons);
            }
        }
        _ => {
            if !payload.contains_key("verdict") && !payload.contains_key("status") {
                checks.push(json!({"name": "generic_verdict_present", "threshold": true, "measured": false, "passed": false}));
                reasons.push("Missing required 'verdict' or 'status' field".to_string());
                return ("INCONCLUSIVE", checks, vb_ok, reasons);
            }
        }
    }

    if let Some(conflict) = check_cross_field_consistency(payload, &mut checks, &mut reasons) {
        return (conflict, checks, vb_ok, reasons);
    }
    ("ACCEPT", checks, vb_ok, reasons)
}

fn inspect_dep_obj(obj: &Value, label: &str, taint_reasons: &mut Vec<String>) {
    let flags = [
        "synthetic",
        "degraded_mode",
        "probabilistic_fallback",
        "unverified",
        "tainted",
    ];
    let Some(m) = obj.as_object() else {
        taint_reasons.push(format!("{}: non-object dependency entry", label));
        return;
    };
    for fl in &flags {
        if let Some(v) = m.get(*fl) {
            if v.as_bool() != Some(false) {
                taint_reasons.push(format!("{}: taint flag '{}'={}", label, fl, v));
            }
        }
    }
    if let Some(v) = m.get("verdict") {
        match v.as_str() {
            Some(sv) => {
                let up = sv.to_ascii_uppercase();
                if up != "ACCEPT" && up != "PASS" {
                    taint_reasons.push(format!("{}: upstream verdict={}", label, sv));
                }
            }
            None => taint_reasons.push(format!("{}: upstream verdict is not a string", label)),
        }
    }
    if let Some(ec) = m.get("exit_code") {
        if ec.as_i64() != Some(0) {
            taint_reasons.push(format!("{}: upstream exit_code is not integer 0", label));
        }
    }
}

fn check_chain_taint(parent_receipts: &[PathBuf], payload: &Map<String, Value>) -> Vec<String> {
    let mut taint_reasons = Vec::new();
    for pr in parent_receipts {
        let name = pr.file_name().and_then(|s| s.to_str()).unwrap_or("parent");
        match read_receipt(pr)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| strict_parse_json(&s).ok())
        {
            Some(v) => inspect_dep_obj(&v, name, &mut taint_reasons),
            None => taint_reasons.push(format!("{}: unreadable or invalid parent receipt", name)),
        }
    }

    if let Some(deps) = payload.get("parent_dependencies") {
        match deps.as_array() {
            Some(arr) => {
                for (i, d) in arr.iter().enumerate() {
                    inspect_dep_obj(d, &format!("parent_dependencies[{}]", i), &mut taint_reasons);
                }
            }
            None => taint_reasons.push("parent_dependencies must be a list".to_string()),
        }
    }
    taint_reasons
}

fn is_windows_shell_script(cmd0: &str) -> bool {
    #[cfg(windows)]
    {
        let lower = cmd0.to_ascii_lowercase();
        lower.ends_with(".bat") || lower.ends_with(".cmd")
    }
    #[cfg(not(windows))]
    {
        let _ = cmd0;
        false
    }
}

/// Replace the verdict of an assembled envelope and rebind the hash chain to it.
fn escalate(env: &mut Value, verdict: &str, exit_code: i32, rule: &str, retryable: bool) {
    env["verdict"] = json!(verdict);
    env["exit_code"] = json!(exit_code);
    env["violated_rule"] = json!(rule);
    env["retryable"] = json!(retryable);
    let artifacts = env
        .get("evidence_artifacts")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if let Some(chain) = env.get_mut("gate_chain").and_then(|v| v.as_object_mut()) {
        bind_chain(chain, verdict, exit_code, &artifacts);
    }
}

pub fn run_gate_cli(args: GateArgs) -> i32 {
    let mono_start = Instant::now();
    let retrieval_time = Utc::now().to_rfc3339();
    let execution_time = Utc::now().to_rfc3339();

    let mut forbidden: Vec<String> = DEFAULT_FORBIDDEN_KEYS
        .iter()
        .map(|s| s.to_string())
        .collect();
    forbidden.extend(args.forbidden_keys.iter().cloned());

    // Collision guard (DEF-A01 / DEF-B06 / TC-COMB-04): NEVER overwrite protected inputs/evidence!
    let mut protected: Vec<PathBuf> = args.evidence_artifacts.clone();
    if let Some(ref p) = args.geom_receipt {
        protected.push(p.clone());
    }
    if let Some(ref p) = args.input_file {
        protected.push(p.clone());
    }
    if let Some(ref p) = args.pre_gate_receipt {
        protected.push(p.clone());
    }
    protected.extend(args.parent_receipts.iter().cloned());

    let mut collision_detected = false;
    let mut hostile_out: Option<&'static str> = None;
    let mut write_failed: Option<String> = None;
    let mut write_out_allowed = args.json_out.is_some();
    if let Some(ref out_p) = args.json_out {
        if let Some(why) = hostile_reason(out_p) {
            // Unsafe output name (device, ADS, link, traversal ...): never opened, never written.
            hostile_out = Some(why);
            write_out_allowed = false;
        } else if protected.iter().any(|ep| paths_alias(ep, out_p)) {
            collision_detected = true;
            write_out_allowed = false;
        }
        if write_out_allowed {
            let sentinel = build_envelope(
                &args,
                "GATE_3_EGRESS_SIEVE",
                "INCONCLUSIVE",
                Some("SENTINEL_IN_PROGRESS"),
                true,
                vec![json!({"name": "execution_in_progress_sentinel", "threshold": true, "measured": false, "passed": false})],
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec!["Non-ACCEPT sentinel written prior to execution".to_string()],
                None,
            );
            if let Err(e) = atomic_write_json(out_p, &sentinel) {
                write_failed = Some(e);
                write_out_allowed = false;
            }
        }
    }

    let finalize = |mut env: Value| -> i32 {
        // R4-2: 13 outranks every other verdict, including entry-guard and gate holds that
        // return before the leak scan of the declared receipts and evidence.
        if env.get("verdict").and_then(|v| v.as_str()) != Some("SECURITY_VIOLATION") {
            let mut hits = Vec::new();
            let declared = args
                .parent_receipts
                .iter()
                .chain(args.geom_receipt.iter())
                .chain(args.pre_gate_receipt.iter())
                .chain(args.evidence_artifacts.iter());
            for p in declared {
                if let Ok(raw) = read_capped(p, MAX_ARTIFACT_BYTES) {
                    let lbl = p.file_name().and_then(|s| s.to_str()).unwrap_or("input");
                    hits.extend(scan_bytes_for_leaks(&raw, lbl, &forbidden));
                    let ext = p.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase());
                    if !args.evidence_artifacts.contains(p)
                        || matches!(ext.as_deref(), Some("json" | "jsonl"))
                    {
                        let txt = String::from_utf8_lossy(&raw);
                        hits.extend(scan_text_uescapes_for_leaks(&txt, lbl, &forbidden));
                    }
                }
            }
            if !hits.is_empty() {
                escalate(&mut env, "SECURITY_VIOLATION", 13, "BLIND_KEY_LEAK", false);
                if let Some(arr) = env.get_mut("checks").and_then(|v| v.as_array_mut()) {
                    arr.push(json!({"name": "blind_leak_guard", "threshold": 0, "measured": hits.len(), "passed": false}));
                }
                let why = redact_reasons(&[format!("Forbidden blind-evaluation key leaked: {:?}", hits)], &forbidden);
                if let Some(arr) = env.get_mut("reasons").and_then(|v| v.as_array_mut()) {
                    arr.extend(why.into_iter().map(|r| json!(r)));
                }
            }
        }
        if let Some(why) = hostile_out {
            if let Some(arr) = env.get_mut("checks").and_then(|v| v.as_array_mut()) {
                arr.push(json!({"name": "json_out_safe_path", "threshold": true, "measured": false, "passed": false}));
            }
            if let Some(arr) = env.get_mut("reasons").and_then(|v| v.as_array_mut()) {
                arr.push(json!(format!("--json-out refused: {}", why)));
            }
            if env.get("verdict").and_then(|v| v.as_str()) != Some("SECURITY_VIOLATION") {
                escalate(&mut env, "SECURITY_VIOLATION", 13, "JSON_OUT_HOSTILE_PATH", false);
            }
        }
        if collision_detected {
            if let Some(arr) = env.get_mut("checks").and_then(|v| v.as_array_mut()) {
                arr.push(json!({"name": "json_out_no_collision", "threshold": true, "measured": false, "passed": false}));
            }
            if let Some(arr) = env.get_mut("reasons").and_then(|v| v.as_array_mut()) {
                arr.push(json!("Entry guard blocked --json-out write due to collision with protected input/evidence"));
            }
            if env.get("verdict").and_then(|v| v.as_str()) == Some("ACCEPT") {
                escalate(&mut env, "INCONCLUSIVE", 12, "JSON_OUT_COLLISION", true);
            }
        }
        let mut write_err = write_failed.clone();
        if write_out_allowed {
            if let Some(ref out_p) = args.json_out {
                if let Err(e) = atomic_write_json(out_p, &env) {
                    write_err = Some(e);
                }
            }
        }
        if let Some(e) = write_err {
            // Never silent: a receipt that could not be written cannot back an ACCEPT.
            eprintln!("[ERROR] --json-out receipt not written: {}", e);
            if let Some(arr) = env.get_mut("checks").and_then(|v| v.as_array_mut()) {
                arr.push(json!({"name": "json_out_written", "threshold": true, "measured": false, "passed": false}));
            }
            if let Some(arr) = env.get_mut("reasons").and_then(|v| v.as_array_mut()) {
                arr.push(json!(format!("--json-out receipt could not be written: {}", e)));
            }
            if env.get("verdict").and_then(|v| v.as_str()) == Some("ACCEPT") {
                escalate(&mut env, "INCONCLUSIVE", 12, "JSON_OUT_WRITE_FAILED", true);
            }
        }
        println!("{}", serde_json::to_string_pretty(&env).unwrap_or_default());
        env.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(12) as i32
    };

    // Entry guards
    if is_blank(&args.gate_id) || is_blank(&args.source_skill) || is_blank(&args.source_commit) {
        return finalize(build_envelope(
            &args,
            "ENTRY_GUARD",
            "INCONCLUSIVE",
            Some("INVALID_ARGUMENT"),
            true,
            vec![json!({"name": "identity_arguments_non_blank", "threshold": true, "measured": false, "passed": false})],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["gate_id, source_skill and source_commit must be non-blank".to_string()],
            None,
        ));
    }
    if args.timeout_sec <= 0 || args.timeout_sec > MAX_TIMEOUT_SEC as i64 {
        return finalize(build_envelope(
            &args,
            "ENTRY_GUARD",
            "INCONCLUSIVE",
            Some("INVALID_TIMEOUT"),
            true,
            vec![json!({"name": "timeout_bounds", "threshold": "1..300", "measured": args.timeout_sec, "passed": false})],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec![format!("timeout_sec must be in 1..={}, got {}", MAX_TIMEOUT_SEC, args.timeout_sec)],
            None,
        ));
    }
    if args.child_cmd.is_empty() {
        return finalize(build_envelope(
            &args,
            "ENTRY_GUARD",
            "INCONCLUSIVE",
            Some("MISSING_CHILD_CMD"),
            true,
            vec![],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["Missing child command after '--'".to_string()],
            None,
        ));
    }
    if args.child_cmd.iter().any(|a| a.is_empty()) || is_windows_shell_script(&args.child_cmd[0]) {
        return finalize(build_envelope(
            &args,
            "ENTRY_GUARD",
            "INCONCLUSIVE",
            Some("INVALID_CHILD_CMD"),
            true,
            vec![json!({"name": "child_cmd_well_formed", "threshold": true, "measured": false, "passed": false})],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["Child command must be non-empty strings and must not be a Windows shell script (.bat/.cmd)".to_string()],
            None,
        ));
    }

    // SEC-02: Scan ALL parent receipts for blind-eval key leaks BEFORE any early return (13 > 11 > 10 > 12 > 0)
    let mut early_parent_leaks = Vec::new();
    for pr in &args.parent_receipts {
        if let Some(raw) = read_receipt(pr) {
            let lbl = format!("parent:{}", pr.file_name().and_then(|s| s.to_str()).unwrap_or("p"));
            early_parent_leaks.extend(scan_bytes_for_leaks(&raw, &lbl, &forbidden));
            let txt = String::from_utf8_lossy(&raw);
            early_parent_leaks.extend(scan_text_uescapes_for_leaks(&txt, &lbl, &forbidden));
        }
    }
    if !early_parent_leaks.is_empty() {
        return finalize(build_envelope(
            &args,
            "GATE_3_PARENT_LEAK_GUARD",
            "SECURITY_VIOLATION",
            Some("BLIND_KEY_LEAK_PARENT"),
            false,
            vec![json!({"name": "parent_blind_leak_guard", "threshold": 0, "measured": early_parent_leaks.len(), "passed": false})],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            redact_reasons(&[format!("Forbidden key leaked in parent receipt: {:?}", early_parent_leaks)], &forbidden),
            None,
        ));
    }

    // --- GATE 1 (MANDATORY geom_precheck + SEC-01/TC-COMB-01 TOCTOU re-hash) ---
    let mut pre_checks = Vec::new();
    let mut g1_input_sha: Option<String> = None;
    let mut g1_status = "MISSING".to_string();
    let mut g1_rec_sha: Option<String> = None;
    let g2_status: String;
    let mut g2_rec_sha: Option<String> = None;
    let mut g2_override_fp: Option<String> = None;

    let mk_chain = |g1_in: &Option<String>,
                    g1_st: &str,
                    g1_rs: &Option<String>,
                    g2_st: &str,
                    g2_rs: &Option<String>,
                    g2_ov: &Option<String>| {
        json!({
            "gate_1_input_sha256": g1_in,
            "gate_1_geom_precheck_status": g1_st,
            "gate_1_receipt_sha256": g1_rs,
            "gate_2_pre_gate_status": g2_st,
            "gate_2_receipt_sha256": g2_rs,
            "gate_2_override_fingerprint": g2_ov
        })
    };

    let Some(ref g1_path) = args.geom_receipt else {
        pre_checks.push(json!({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": "MISSING", "passed": false}));
        g2_status = "SKIPPED_AFTER_GATE_1_MISSING".to_string();
        return finalize(build_envelope(
            &args,
            "GATE_1_INGRESS_GEOM",
            "INCONCLUSIVE",
            Some("MISSING_GATE_1_RECEIPT"),
            true,
            pre_checks,
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["Gate 1 (--geom-receipt) is mandatory for 3-stage serial gate".to_string()],
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    };

    let g1_raw = match read_capped(g1_path, MAX_RECEIPT_BYTES) {
        Ok(b) => b,
        Err(_) => {
            g1_status = "ERROR".to_string();
            g2_status = "SKIPPED_AFTER_GATE_1_ERROR".to_string();
            return finalize(build_envelope(
                &args,
                "GATE_1_INGRESS_GEOM",
                "INCONCLUSIVE",
                Some("UNREADABLE_GATE_1_RECEIPT"),
                true,
                vec![json!({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": "INVALID_RECEIPT", "passed": false})],
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec!["Gate 1 receipt unreadable".to_string()],
                Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
            ));
        }
    };
    g1_rec_sha = Some(sha256_hex(&g1_raw));
    let g1_txt = String::from_utf8_lossy(&g1_raw).to_string();
    let mut g1_leaks = scan_bytes_for_leaks(&g1_raw, "geom_receipt", &forbidden);
    g1_leaks.extend(scan_text_uescapes_for_leaks(&g1_txt, "geom_receipt", &forbidden));
    if !g1_leaks.is_empty() {
        g1_status = "SECURITY_VIOLATION".to_string();
        g2_status = "SKIPPED_AFTER_GATE_1_LEAK".to_string();
        return finalize(build_envelope(
            &args,
            "GATE_1_INGRESS_GEOM",
            "SECURITY_VIOLATION",
            Some("BLIND_KEY_LEAK_GATE_1"),
            false,
            vec![json!({"name": "gate_1_blind_leak_guard", "threshold": 0, "measured": g1_leaks.len(), "passed": false})],
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            redact_reasons(&[format!("Forbidden key leaked in Gate 1 receipt: {:?}", g1_leaks)], &forbidden),
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    }

    let g1_strict_txt = std::str::from_utf8(&g1_raw).ok();
    let g1_obj = match g1_strict_txt.map(strict_parse_json) {
        Some(Ok(Value::Object(m))) if m.get("schema").and_then(|v| v.as_str()) == Some("yamrail.geom_precheck.v1") => m,
        _ => {
            g1_status = "ERROR".to_string();
            g2_status = "SKIPPED_AFTER_GATE_1_ERROR".to_string();
            return finalize(build_envelope(
                &args,
                "GATE_1_INGRESS_GEOM",
                "INCONCLUSIVE",
                Some("INVALID_GATE_1_SCHEMA"),
                true,
                vec![json!({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": "INVALID_RECEIPT", "passed": false})],
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec!["Invalid Gate 1 receipt schema".to_string()],
                Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
            ));
        }
    };

    let raw_st = g1_obj.get("geom_precheck_status").and_then(|v| v.as_str()).unwrap_or("INVALID_ENUM");
    g1_status = match raw_st {
        "PASS" | "REJECT" | "OUT_OF_SCOPE" | "ERROR" => raw_st.to_string(),
        _ => "INVALID_ENUM".to_string(),
    };
    if let Some(s) = g1_obj.get("input_sha256").and_then(|v| v.as_str()) {
        if is_hex64(s) {
            g1_input_sha = Some(s.to_string());
        }
    }
    let g1_ok = g1_status == "PASS" && g1_input_sha.is_some();
    pre_checks.push(json!({"name": "gate_1_geom_precheck", "threshold": "PASS", "measured": g1_status, "passed": g1_ok}));
    if !g1_ok {
        let v = match g1_status.as_str() {
            "OUT_OF_SCOPE" => "OUT_OF_SCOPE",
            "REJECT" => "REJECT",
            _ => "INCONCLUSIVE",
        };
        g2_status = "SKIPPED_AFTER_GATE_1_FAIL".to_string();
        return finalize(build_envelope(
            &args,
            "GATE_1_INGRESS_GEOM",
            v,
            Some("GATE_1_REJECTED"),
            true,
            pre_checks,
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec![format!("Gate 1 (geom_precheck) did not PASS (status={})", g1_status)],
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    }

    // SEC-01 & TC-COMB-01: Mandatory --input-file TOCTOU re-hash verification
    let Some(ref in_file) = args.input_file else {
        pre_checks.push(json!({"name": "gate_1_toctou_rehash", "threshold": g1_input_sha, "measured": "MISSING_INPUT_FILE", "passed": false}));
        g2_status = "SKIPPED_AFTER_MISSING_INPUT_FILE".to_string();
        return finalize(build_envelope(
            &args,
            "GATE_1_TOCTOU_CHECK",
            "INCONCLUSIVE",
            Some("SEC_01_MISSING_INPUT_FILE"),
            true,
            pre_checks,
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["SEC-01: --input-file is mandatory for Gate 1 TOCTOU re-hash verification".to_string()],
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    };
    let actual_in_sha = match read_capped(in_file, MAX_INPUT_BYTES) {
        Ok(b) => sha256_hex(&b),
        Err(_) => {
            g2_status = "SKIPPED_AFTER_TOCTOU_READ_ERROR".to_string();
            return finalize(build_envelope(
                &args,
                "GATE_1_TOCTOU_CHECK",
                "INCONCLUSIVE",
                Some("TOCTOU_INPUT_UNREADABLE"),
                true,
                pre_checks,
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec!["TOCTOU input file unreadable".to_string()],
                Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
            ));
        }
    };
    let toctou_ok = g1_input_sha.as_deref() == Some(actual_in_sha.as_str());
    pre_checks.push(json!({"name": "gate_1_toctou_rehash", "threshold": g1_input_sha, "measured": actual_in_sha, "passed": toctou_ok}));
    if !toctou_ok {
        g1_status = "TOCTOU_HASH_MISMATCH".to_string();
        g2_status = "SKIPPED_AFTER_TOCTOU_VIOLATION".to_string();
        return finalize(build_envelope(
            &args,
            "GATE_1_TOCTOU_CHECK",
            "SECURITY_VIOLATION",
            Some("TC_COMB_01_TOCTOU_HASH_MISMATCH"),
            false,
            pre_checks,
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["TC-COMB-01 TOCTOU detected: input file SHA-256 mutated after Gate 1 precheck".to_string()],
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    }

    // --- GATE 2: Pravda Screen v0.5 HOLD lock (DEF-B05) ---
    if let Some(ref p_rec) = args.pre_gate_receipt {
        if let Some(raw_p) = read_receipt(p_rec) {
            g2_rec_sha = Some(sha256_hex(&raw_p));
            let mut g2_leaks = scan_bytes_for_leaks(&raw_p, "pre_gate_receipt", &forbidden);
            g2_leaks.extend(scan_text_uescapes_for_leaks(&String::from_utf8_lossy(&raw_p), "pre_gate_receipt", &forbidden));
            if !g2_leaks.is_empty() {
                g2_status = "SECURITY_VIOLATION".to_string();
                return finalize(build_envelope(
                    &args,
                    "GATE_2_PRE_SOLVER_PRAVDA",
                    "SECURITY_VIOLATION",
                    Some("BLIND_KEY_LEAK_GATE_2"),
                    false,
                    vec![json!({"name": "gate_2_blind_leak_guard", "threshold": 0, "measured": g2_leaks.len(), "passed": false})],
                    false,
                    vec![],
                    &retrieval_time,
                    &execution_time,
                    mono_start,
                    None,
                    redact_reasons(&[format!("Forbidden key leaked in Gate 2 receipt: {:?}", g2_leaks)], &forbidden),
                    Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
                ));
            }
        }
        g2_status = "HOLD_PRAVDA_V05_NOT_YET_PROMOTED_EXIT_78".to_string();
        pre_checks.push(json!({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_2_PRE_SOLVER_PRAVDA",
            "INCONCLUSIVE",
            Some("PRAVDA_V05_NOT_PROMOTED_HOLD"),
            false,
            pre_checks,
            false,
            vec![],
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["Gate 2 (Pravda Screen v0.5) is not yet promoted; locked to HOLD (78 -> 12).".to_string()],
            Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
        ));
    }

    match args.human_override_token.as_deref().map(ascii_trim) {
        Some(tok) if !tok.is_empty() => {
            g2_override_fp = Some(redact_key_id(tok));
            g2_status = "HUMAN_OVERRIDE_INTERIM_V04_HOLD".to_string();
            pre_checks.push(json!({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": true}));
        }
        _ => {
            g2_status = "HOLD_PRAVDA_V04_UNPROMOTED_EXIT_78".to_string();
            pre_checks.push(json!({"name": "gate_2_pravda_v05_pre_gate", "threshold": "PROMOTED_V05_OR_HUMAN_OVERRIDE", "measured": g2_status, "passed": false}));
            return finalize(build_envelope(
                &args,
                "GATE_2_PRE_SOLVER_PRAVDA",
                "INCONCLUSIVE",
                Some("PRAVDA_V04_UNPROMOTED_HOLD"),
                false,
                pre_checks,
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec!["Gate 2 (Pravda Screen) is unpromoted (v0.4 FINDING-V04-01); blocked fail-closed with HOLD (78 -> 12).".to_string()],
                Some(mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp)),
            ));
        }
    }

    let gate_chain = mk_chain(&g1_input_sha, &g1_status, &g1_rec_sha, &g2_status, &g2_rec_sha, &g2_override_fp);

    // --- GATE 3: Isolated subprocess execution with Win32 Job Object (FIX-DEF-A04) ---
    let run = match run_subprocess_isolated(&args.child_cmd, args.timeout_sec as u64) {
        Ok(r) => r,
        Err(e) => {
            pre_checks.push(json!({"name": "subprocess_spawn", "threshold": "OK", "measured": "SPAWN_ERR", "passed": false}));
            return finalize(build_envelope(
                &args,
                "GATE_3_EGRESS_SIEVE",
                "INCONCLUSIVE",
                Some("SUBPROCESS_SPAWN_ERROR"),
                true,
                pre_checks,
                false,
                vec![],
                &retrieval_time,
                &execution_time,
                mono_start,
                None,
                vec![e],
                Some(gate_chain),
            ));
        }
    };

    // Single-read artifact hashing + UTF-8/UTF-16/\uXXXX leak scan (13 ALWAYS beats 12!)
    let mut leak_hits = Vec::new();
    leak_hits.extend(scan_bytes_for_leaks(&run.stdout, "stdout", &forbidden));
    leak_hits.extend(scan_bytes_for_leaks(&run.stderr, "stderr", &forbidden));
    let stdout_txt = ascii_trim(&String::from_utf8_lossy(&run.stdout)).to_string();
    let stderr_txt = String::from_utf8_lossy(&run.stderr).to_string();
    leak_hits.extend(scan_text_uescapes_for_leaks(&stdout_txt, "stdout", &forbidden));
    leak_hits.extend(scan_text_uescapes_for_leaks(&stderr_txt, "stderr", &forbidden));

    let mut evidence_list = Vec::new();
    let mut missing_artifacts = Vec::new();
    for ep in &args.evidence_artifacts {
        match read_capped(ep, MAX_ARTIFACT_BYTES) {
            Ok(raw) => {
                let name = ep.file_name().and_then(|s| s.to_str()).unwrap_or("artifact");
                evidence_list.push(json!({"path": ep.to_string_lossy().replace('\\', "/"), "sha256": sha256_hex(&raw)}));
                leak_hits.extend(scan_bytes_for_leaks(&raw, name, &forbidden));
                if matches!(ep.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(), Some("json" | "jsonl")) {
                    leak_hits.extend(scan_text_uescapes_for_leaks(&String::from_utf8_lossy(&raw), name, &forbidden));
                }
            }
            Err(_) => missing_artifacts.push(ep.to_string_lossy().replace('\\', "/")),
        }
    }

    let mut parsed_payload: Option<Value> = None;
    let mut parse_error: Option<String> = None;
    if stdout_txt.is_empty() {
        parse_error = Some("Empty validator stdout".to_string());
    } else {
        match strict_parse_json(&stdout_txt) {
            Ok(v) => {
                match scan_json_value_for_leaks(&v, &forbidden, 0) {
                    Ok(jh) => {
                        leak_hits.extend(jh);
                        parsed_payload = Some(v);
                    }
                    Err(e) => parse_error = Some(e),
                }
            }
            Err(e) => parse_error = Some(e),
        }
    }

    if !leak_hits.is_empty() {
        pre_checks.push(json!({"name": "blind_leak_guard", "threshold": 0, "measured": leak_hits.len(), "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_3_EGRESS_SIEVE",
            "SECURITY_VIOLATION",
            Some("BLIND_KEY_LEAK"),
            false,
            pre_checks,
            false,
            evidence_list,
            &retrieval_time,
            &execution_time,
            mono_start,
            run.exit_code,
            redact_reasons(&[format!("Forbidden blind-evaluation key leaked: {:?}", leak_hits)], &forbidden),
            Some(gate_chain),
        ));
    }

    // R4-2: a declared OUT_OF_SCOPE (11) or REJECT (10) outranks an INCONCLUSIVE (12) hold.
    let held_verdict: &'static str = match &parsed_payload {
        Some(Value::Object(m)) => match evaluate_adapter(&args.adapter, m).0 {
            "OUT_OF_SCOPE" => "OUT_OF_SCOPE",
            "REJECT" => "REJECT",
            _ => "INCONCLUSIVE",
        },
        _ => "INCONCLUSIVE",
    };

    if run.timed_out {
        pre_checks.push(json!({"name": "subprocess_timeout", "threshold": format!("<= {}s", args.timeout_sec), "measured": "TIMEOUT", "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_3_EGRESS_SIEVE",
            held_verdict,
            Some("SUBPROCESS_TIMEOUT"),
            true,
            pre_checks,
            false,
            evidence_list,
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec![format!("Isolated validator timed out after {}s (JobObject process tree reaped)", args.timeout_sec)],
            Some(gate_chain),
        ));
    }

    if run.output_truncated {
        pre_checks.push(json!({"name": "child_output_within_limit", "threshold": true, "measured": false, "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_3_EGRESS_SIEVE",
            "INCONCLUSIVE",
            Some("CHILD_OUTPUT_TOO_LARGE"),
            true,
            pre_checks,
            false,
            evidence_list,
            &retrieval_time,
            &execution_time,
            mono_start,
            None,
            vec!["Child output exceeded the capture limit; the child was stopped".to_string()],
            Some(gate_chain),
        ));
    }

    if !missing_artifacts.is_empty() {
        pre_checks.push(json!({"name": "evidence_artifacts_present", "threshold": true, "measured": false, "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_3_EGRESS_SIEVE",
            held_verdict,
            Some("MISSING_EVIDENCE_ARTIFACT"),
            true,
            pre_checks,
            false,
            evidence_list,
            &retrieval_time,
            &execution_time,
            mono_start,
            run.exit_code,
            vec![format!("Missing evidence artifacts: {:?}", missing_artifacts)],
            Some(gate_chain),
        ));
    }

    if run.exit_code == Some(LEGACY_HOLD_EXIT_CODE) {
        pre_checks.push(json!({"name": "legacy_hold_exit_78_bridge", "threshold": 0, "measured": 78, "passed": false}));
        return finalize(build_envelope(
            &args,
            "GATE_3_EGRESS_SIEVE",
            held_verdict,
            Some("LEGACY_HOLD_EXIT_78"),
            false,
            pre_checks,
            false,
            evidence_list,
            &retrieval_time,
            &execution_time,
            mono_start,
            run.exit_code,
            vec!["Child emitted legacy HOLD exit code 78; bridged fail-closed to INCONCLUSIVE (Exit 12)".to_string()],
            Some(gate_chain),
        ));
    }

    let payload_map = match parsed_payload {
        Some(Value::Object(m)) if parse_error.is_none() => m,
        _ => {
            pre_checks.push(json!({"name": "validator_json_parse", "threshold": "valid_json_object", "measured": "INVALID", "passed": false}));
            return finalize(build_envelope(
                &args,
                "GATE_3_EGRESS_SIEVE",
                "INCONCLUSIVE",
                Some("MALFORMED_VALIDATOR_JSON"),
                true,
                pre_checks,
                false,
                evidence_list,
                &retrieval_time,
                &execution_time,
                mono_start,
                run.exit_code,
                vec![format!("Malformed validator JSON: {}", parse_error.unwrap_or_else(|| "root must be object".to_string()))],
                Some(gate_chain),
            ));
        }
    };

    let (mut verdict, mut adapter_checks, vb_ok, mut reasons) =
        evaluate_adapter(&args.adapter, &payload_map);

    let taint_reasons = check_chain_taint(&args.parent_receipts, &payload_map);
    if !taint_reasons.is_empty() {
        adapter_checks.push(json!({"name": "chain_taint_free", "threshold": true, "measured": false, "passed": false}));
        reasons.extend(taint_reasons);
        if verdict == "ACCEPT" {
            verdict = "INCONCLUSIVE";
        }
    }

    if run.exit_code != Some(0) && verdict == "ACCEPT" {
        adapter_checks.push(json!({"name": "child_exit_code_zero", "threshold": 0, "measured": run.exit_code, "passed": false}));
        reasons.push(format!("Child exited {:?}; ACCEPT downgraded fail-closed to INCONCLUSIVE", run.exit_code));
        verdict = "INCONCLUSIVE";
    }

    pre_checks.extend(adapter_checks);
    let violated_rule = if verdict == "ACCEPT" { None } else { Some(verdict) };
    let retryable = matches!(verdict, "REJECT" | "OUT_OF_SCOPE" | "INCONCLUSIVE");
    finalize(build_envelope(
        &args,
        "GATE_3_EGRESS_SIEVE",
        verdict,
        violated_rule,
        retryable,
        pre_checks,
        vb_ok,
        evidence_list,
        &retrieval_time,
        &execution_time,
        mono_start,
        run.exit_code,
        redact_reasons(&reasons, &forbidden),
        Some(gate_chain),
    ))
}
