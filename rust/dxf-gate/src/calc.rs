//! YamRail: Pure-Rust SLM lightweight deterministic solvers (zero external kernels).
//!
//! Subcommands:
//!   - `calc tolerance-stackup`: Worst-case / RSS / deterministic xorshift64 Monte Carlo
//!   - `calc machine-sizing`: Shaft / bolt / spring static safety factor verification
//!   - `calc margin-check`: Dimensional unit consistency & safety margin (ms >= 0) check
//!
//! Zero panics on hostile SLM input: negative dimensions, zero division, NaN/Inf, or
//! excessive Monte Carlo samples return Exit 11 (OUT_OF_SCOPE); failed safety margins
//! return Exit 10 (REJECT).

use crate::strict_json::strict_parse_json;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::Path;

const MAX_MC_SAMPLES: u64 = 100_000;

fn emit_calc(
    calc_kind: &str,
    verdict: &str,
    exit_code: i32,
    violated_rule: Option<&str>,
    retryable: bool,
    metrics: Value,
    reasons: Vec<String>,
) -> i32 {
    let now = Utc::now().to_rfc3339();
    let rec = json!({
        "schema": "yamrail.sieve_calc.v1",
        "gate_stage": format!("CALC_{}", calc_kind.to_ascii_uppercase().replace('-', "_")),
        "calc_kind": calc_kind,
        "verdict": verdict,
        "exit_code": exit_code,
        "violated_rule": violated_rule,
        "retryable": retryable,
        "validity_bounds_checked": exit_code != 11 && exit_code != 12,
        "metrics": metrics,
        "reasons": reasons,
        "time_anchor": {"retrieval_time": now, "execution_time": now, "receipt_time": now},
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": false
    });
    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
    exit_code
}

enum LoadErr {
    InvalidJson(String),
    NonFinite(String),
}

fn load_input_object(path: &Path) -> Result<serde_json::Map<String, Value>, LoadErr> {
    let raw = crate::pathguard::read_capped(path, crate::pathguard::MAX_JSON_BYTES)
        .map_err(|e| LoadErr::InvalidJson(format!("Failed to read input: {}", e.describe())))?;
    let txt = std::str::from_utf8(&raw)
        .map_err(|_| LoadErr::InvalidJson("Input is not valid UTF-8".to_string()))?;
    match strict_parse_json(txt) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(LoadErr::InvalidJson("Input JSON root must be an object".to_string())),
        Err(e) if e.starts_with("Non-finite float") => Err(LoadErr::NonFinite(e)),
        Err(e) => Err(LoadErr::InvalidJson(e)),
    }
}

fn emit_load_err(calc_kind: &str, err: LoadErr) -> i32 {
    match err {
        LoadErr::NonFinite(e) => emit_calc(
            calc_kind,
            "OUT_OF_SCOPE",
            11,
            Some("OOD_NON_FINITE_NUMBER"),
            true,
            json!({}),
            vec![e],
        ),
        LoadErr::InvalidJson(e) => emit_calc(
            calc_kind,
            "INCONCLUSIVE",
            12,
            Some("INVALID_INPUT_JSON"),
            true,
            json!({}),
            vec![e],
        ),
    }
}

fn req_finite_f64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<f64, String> {
    let v = obj
        .get(key)
        .and_then(|x| x.as_f64())
        .ok_or_else(|| format!("Missing or non-numeric field '{}'", key))?;
    if !v.is_finite() {
        return Err(format!("Field '{}' is non-finite", key));
    }
    Ok(v)
}

/// Deterministic xorshift64* PRNG (no external rand crate needed; 100% bit-reproducible).
struct XorShift64(u64);
impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    /// Uniform in [-1.0, 1.0]
    fn next_unit_signed(&mut self) -> f64 {
        let u = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        2.0 * u - 1.0
    }
}

pub fn run_tolerance_stackup(input_path: &Path) -> i32 {
    let obj = match load_input_object(input_path) {
        Ok(o) => o,
        Err(e) => return emit_load_err("tolerance-stackup", e),
    };

    let spec_min = match req_finite_f64(&obj, "spec_min") {
        Ok(v) => v,
        Err(e) => {
            return emit_calc(
                "tolerance-stackup",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_SPEC_BOUNDS"),
                true,
                json!({}),
                vec![e],
            )
        }
    };
    let spec_max = match req_finite_f64(&obj, "spec_max") {
        Ok(v) => v,
        Err(e) => {
            return emit_calc(
                "tolerance-stackup",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_SPEC_BOUNDS"),
                true,
                json!({}),
                vec![e],
            )
        }
    };
    if spec_min >= spec_max {
        return emit_calc(
            "tolerance-stackup",
            "OUT_OF_SCOPE",
            11,
            Some("OOD_SPEC_MIN_GE_MAX"),
            true,
            json!({}),
            vec!["spec_min must be strictly less than spec_max".to_string()],
        );
    }

    let samples = match obj.get("mc_samples") {
        None => 10_000,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=MAX_MC_SAMPLES).contains(&n) => n,
            _ => {
                return emit_calc(
                    "tolerance-stackup",
                    "OUT_OF_SCOPE",
                    11,
                    Some("OOD_MC_SAMPLES"),
                    true,
                    json!({"mc_samples": v, "max_allowed": MAX_MC_SAMPLES}),
                    vec![format!(
                        "mc_samples must be a positive integer in 1..={}",
                        MAX_MC_SAMPLES
                    )],
                );
            }
        },
    };
    let seed = obj.get("mc_seed").and_then(|v| v.as_u64()).unwrap_or(20261204);

    let dims = match obj.get("dimensions").and_then(|v| v.as_array()) {
        Some(a) if !a.is_empty() && a.len() <= 256 => a,
        _ => {
            return emit_calc(
                "tolerance-stackup",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_DIMENSIONS_LIST"),
                true,
                json!({}),
                vec!["dimensions must be a non-empty array (1..=256)".to_string()],
            )
        }
    };

    let mut parsed_dims: Vec<(f64, f64, f64)> = Vec::with_capacity(dims.len());
    for (idx, d) in dims.iter().enumerate() {
        let Some(dm) = d.as_object() else {
            return emit_calc(
                "tolerance-stackup",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_DIMENSION_ENTRY"),
                true,
                json!({}),
                vec![format!("dimensions[{}] must be an object", idx)],
            );
        };
        let nom = match req_finite_f64(dm, "nominal") {
            Ok(v) if v >= 0.0 && !v.is_sign_negative() => v,
            _ => {
                return emit_calc(
                    "tolerance-stackup",
                    "OUT_OF_SCOPE",
                    11,
                    Some("OOD_NEGATIVE_NOMINAL"),
                    true,
                    json!({}),
                    vec![format!("dimensions[{}].nominal must be finite >= +0.0", idx)],
                )
            }
        };
        let tol = match req_finite_f64(dm, "tol") {
            Ok(v) if v >= 0.0 && !v.is_sign_negative() => v,
            _ => {
                return emit_calc(
                    "tolerance-stackup",
                    "OUT_OF_SCOPE",
                    11,
                    Some("OOD_NEGATIVE_TOLERANCE"),
                    true,
                    json!({}),
                    vec![format!("dimensions[{}].tol must be finite >= +0.0", idx)],
                )
            }
        };
        // CRIT-001: If 'sign' key is present, it MUST be numeric +1 or -1 (never silently coerce string/null to +1!)
        let sign = match dm.get("sign") {
            None => 1.0,
            Some(v) => match v.as_f64() {
                Some(s) if s == 1.0 || s == -1.0 => s,
                _ => {
                    return emit_calc(
                        "tolerance-stackup",
                        "OUT_OF_SCOPE",
                        11,
                        Some("OOD_INVALID_SIGN"),
                        true,
                        json!({}),
                        vec![format!("dimensions[{}].sign must be numeric +1 or -1", idx)],
                    )
                }
            },
        };
        parsed_dims.push((nom, tol, sign));
    }

    let nominal_gap: f64 = parsed_dims.iter().map(|(n, _, s)| n * s).sum();
    let wc_half: f64 = parsed_dims.iter().map(|(_, t, _)| *t).sum();
    let rss_half: f64 = parsed_dims.iter().map(|(_, t, _)| t * t).sum::<f64>().sqrt();
    let wc_min = nominal_gap - wc_half;
    let wc_max = nominal_gap + wc_half;
    let rss_min = nominal_gap - rss_half;
    let rss_max = nominal_gap + rss_half;
    // CRIT-002: Reject any derived non-finite overflow before evaluation
    if ![nominal_gap, wc_half, rss_half, wc_min, wc_max, rss_min, rss_max]
        .iter()
        .all(|v| v.is_finite())
    {
        return emit_calc(
            "tolerance-stackup",
            "OUT_OF_SCOPE",
            11,
            Some("OOD_DERIVED_OVERFLOW"),
            true,
            json!({}),
            vec!["Derived stack-up metric overflowed to non-finite value".to_string()],
        );
    }

    let mut rng = XorShift64::new(seed);
    let mut mc_out_of_spec: u64 = 0;
    for _ in 0..samples {
        let mut g = nominal_gap;
        for (_, t, s) in &parsed_dims {
            g += s * t * rng.next_unit_signed();
        }
        if g < spec_min || g > spec_max {
            mc_out_of_spec += 1;
        }
    }
    let mc_pass_rate = 1.0 - (mc_out_of_spec as f64 / samples as f64);

    let wc_pass = wc_min >= spec_min && wc_max <= spec_max;
    let metrics = json!({
        "nominal_gap": nominal_gap,
        "wc_min": wc_min,
        "wc_max": wc_max,
        "rss_min": rss_min,
        "rss_max": rss_max,
        "spec_min": spec_min,
        "spec_max": spec_max,
        "mc_samples": samples,
        "mc_seed": seed,
        "mc_out_of_spec": mc_out_of_spec,
        "mc_pass_rate": mc_pass_rate,
        "worst_case_pass": wc_pass
    });

    if wc_pass {
        emit_calc("tolerance-stackup", "ACCEPT", 0, None, false, metrics, vec![])
    } else {
        emit_calc(
            "tolerance-stackup",
            "REJECT",
            10,
            Some("TOLERANCE_WORST_CASE_OUT_OF_SPEC"),
            true,
            metrics,
            vec![format!(
                "Worst-case range [{:.6}, {:.6}] violates spec [{:.6}, {:.6}]",
                wc_min, wc_max, spec_min, spec_max
            )],
        )
    }
}

pub fn run_machine_sizing(input_path: &Path) -> i32 {
    let obj = match load_input_object(input_path) {
        Ok(o) => o,
        Err(e) => return emit_load_err("machine-sizing", e),
    };

    let yield_mpa = match req_finite_f64(&obj, "yield_strength_mpa") {
        Ok(v) if v > 0.0 => v,
        _ => {
            return emit_calc(
                "machine-sizing",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_YIELD_STRENGTH"),
                true,
                json!({}),
                vec!["yield_strength_mpa must be finite > 0".to_string()],
            )
        }
    };
    let applied_mpa = match req_finite_f64(&obj, "applied_stress_mpa") {
        Ok(v) if v > 0.0 => v,
        _ => {
            return emit_calc(
                "machine-sizing",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_APPLIED_STRESS"),
                true,
                json!({}),
                vec!["applied_stress_mpa must be finite > 0 (prevents zero division)".to_string()],
            )
        }
    };
    let min_sf = match req_finite_f64(&obj, "min_safety_factor") {
        Ok(v) if v >= 1.0 => v,
        _ => {
            return emit_calc(
                "machine-sizing",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_MIN_SAFETY_FACTOR"),
                true,
                json!({}),
                vec!["min_safety_factor must be finite >= 1.0".to_string()],
            )
        }
    };

    let sf = yield_mpa / applied_mpa;
    let ms = (sf / min_sf) - 1.0;
    if !sf.is_finite() || !ms.is_finite() {
        return emit_calc(
            "machine-sizing",
            "OUT_OF_SCOPE",
            11,
            Some("OOD_DERIVED_OVERFLOW"),
            true,
            json!({}),
            vec!["Derived safety_factor or ms overflowed to non-finite value".to_string()],
        );
    }
    let metrics = json!({
        "yield_strength_mpa": yield_mpa,
        "applied_stress_mpa": applied_mpa,
        "min_safety_factor": min_sf,
        "safety_factor": sf,
        "margin_of_safety_ms": ms
    });

    if sf >= min_sf && ms >= 0.0 {
        emit_calc("machine-sizing", "ACCEPT", 0, None, false, metrics, vec![])
    } else {
        emit_calc(
            "machine-sizing",
            "REJECT",
            10,
            Some("INSUFFICIENT_SAFETY_FACTOR"),
            true,
            metrics,
            vec![format!(
                "Safety factor {:.4} < required {:.4} (ms={:.4})",
                sf, min_sf, ms
            )],
        )
    }
}

pub fn run_margin_check(input_path: &Path) -> i32 {
    let obj = match load_input_object(input_path) {
        Ok(o) => o,
        Err(e) => return emit_load_err("margin-check", e),
    };

    let allow_val = match req_finite_f64(&obj, "allowable") {
        Ok(v) if v > 0.0 => v,
        _ => {
            return emit_calc(
                "margin-check",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_ALLOWABLE"),
                true,
                json!({}),
                vec!["allowable must be finite > 0".to_string()],
            )
        }
    };
    let demand_val = match req_finite_f64(&obj, "demand") {
        Ok(v) if v > 0.0 => v,
        _ => {
            return emit_calc(
                "margin-check",
                "OUT_OF_SCOPE",
                11,
                Some("OOD_DEMAND"),
                true,
                json!({}),
                vec!["demand must be finite > 0".to_string()],
            )
        }
    };
    let u_allow = obj
        .get("allowable_unit")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let u_demand = obj
        .get("demand_unit")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if u_allow.is_empty() || u_demand.is_empty() {
        return emit_calc(
            "margin-check",
            "OUT_OF_SCOPE",
            11,
            Some("OOD_MISSING_UNIT"),
            true,
            json!({}),
            vec!["allowable_unit and demand_unit are required".to_string()],
        );
    }
    if u_allow != u_demand {
        return emit_calc(
            "margin-check",
            "REJECT",
            10,
            Some("UNIT_MISMATCH"),
            true,
            json!({"allowable_unit": u_allow, "demand_unit": u_demand}),
            vec![format!(
                "Dimensional unit mismatch: '{}' != '{}'",
                u_allow, u_demand
            )],
        );
    }

    let ms = (allow_val / demand_val) - 1.0;
    if !ms.is_finite() {
        return emit_calc(
            "margin-check",
            "OUT_OF_SCOPE",
            11,
            Some("OOD_DERIVED_OVERFLOW"),
            true,
            json!({}),
            vec!["Derived margin_of_safety overflowed to non-finite value".to_string()],
        );
    }
    let metrics = json!({
        "allowable": allow_val,
        "demand": demand_val,
        "unit": u_allow,
        "ms": ms
    });
    if ms >= 0.0 {
        emit_calc("margin-check", "ACCEPT", 0, None, false, metrics, vec![])
    } else {
        emit_calc(
            "margin-check",
            "REJECT",
            10,
            Some("NEGATIVE_MARGIN_OF_SAFETY"),
            true,
            metrics,
            vec![format!("Margin of safety ms={:.4} < 0", ms)],
        )
    }
}
