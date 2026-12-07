//! Isolated file-IPC worker runner (`worker-run`) for GPL/LGPL solvers.
//! Enforces TC-COMB-05, SEC-03, DEF-B07, and FIX-DEF-A04 (Win32 Job Object).

use crate::pathguard::{hostile_reason, read_capped, MAX_INPUT_BYTES, MAX_RECEIPT_BYTES};
use crate::process_job::run_subprocess_isolated;
use crate::strict_json::{sha256_hex, strict_parse_json};
use chrono::Utc;
use serde_json::{json, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};

fn has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn has_forbidden_win_prefix(raw: &str, p: &Path) -> bool {
    // SEC-WIN-UNC-MIXED-SEP + SEC-WIN-NT-PREFIX-BYPASS:
    // Normalize '/' -> '\\' and reject ALL UNC/extended/device (`\\...`) and NT namespace (`\??\...`)
    // prefixes, plus any Windows Component::Prefix other than plain Prefix::Disk.
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\\") || norm.starts_with(r"\??\") {
        return true;
    }
    if let Some(Component::Prefix(pref)) = p.components().next() {
        if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
            return true;
        }
    }
    false
}

fn has_dangling_reparse_point(abs: &Path) -> bool {
    // If any component along `abs` is a symlink/reparse point whose target cannot be canonicalized
    // (dangling symlink/junction), reject fail-closed.
    let mut probe = PathBuf::new();
    for comp in abs.components() {
        probe.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&probe) {
            if meta.file_type().is_symlink() && fs::canonicalize(&probe).is_err() {
                return true;
            }
        }
    }
    false
}

fn is_drive_relative(p: &Path) -> bool {
    // Windows drive-relative path like `C:..\outside` or `C:foo` has Prefix without RootDir.
    let mut comps = p.components();
    if matches!(comps.next(), Some(Component::Prefix(_))) {
        !matches!(comps.next(), Some(Component::RootDir))
    } else {
        false
    }
}

fn resolve_lexical(base: &Path, target: &Path) -> PathBuf {
    let combined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    let mut out = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Canonicalize `path` even when its leaf does not exist yet by walking up to
/// the deepest existing ancestor, canonicalizing it (resolving symlinks and
/// Windows NTFS junctions), and re-appending the remaining relative tail.
fn canonicalize_best_effort(path: &Path, cwd: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let abs = resolve_lexical(cwd, path);
    let mut cur = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        match cur.parent() {
            Some(parent) => {
                cur = parent;
                if let Ok(mut canon_parent) = fs::canonicalize(cur) {
                    for seg in tail.into_iter().rev() {
                        canon_parent.push(seg);
                    }
                    return canon_parent;
                }
            }
            None => break,
        }
    }
    abs
}

fn is_confined(path: &Path, work_dir: &Path) -> bool {
    let raw = path.to_string_lossy();
    if has_forbidden_win_prefix(&raw, path) || is_drive_relative(path) || has_parent_dir(path) {
        return false;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let abs_lexical = resolve_lexical(&cwd, path);
    if has_dangling_reparse_point(&abs_lexical) {
        return false;
    }
    let wd_abs = canonicalize_best_effort(work_dir, &cwd);
    // SEC-001 + symlink/junction escape guard: resolve relative paths against CWD and
    // resolve any existing ancestor symlinks/junctions even for not-yet-created leaves.
    let target_abs = canonicalize_best_effort(path, &cwd);
    let wd_s = wd_abs
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    let t_s = target_abs
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    t_s == wd_s || t_s.starts_with(&format!("{}\\", wd_s)) || t_s.starts_with(&format!("{}/", wd_s))
}

fn check_hostile_cmd(
    worker_cmd: &[String],
    work_dir: &Path,
    min_mesh_size: f64,
) -> Option<(&'static str, i32, String)> {
    // 1. Path traversal / out-of-work-dir path escape -> Exit 13 (SECURITY_VIOLATION)
    let mut skip_next_inline_code = false;
    for tok in worker_cmd.iter().skip(1) {
        // SEC-002: Only exempt exact `-c` code argument (never `-config=...` or `-cache=...`)!
        if skip_next_inline_code {
            skip_next_inline_code = false;
            continue;
        }
        if tok == "-c" {
            skip_next_inline_code = true;
            continue;
        }
        let candidate = if tok.starts_with('-') && tok.contains('=') {
            tok.split_once('=').map(|(_, v)| v).unwrap_or("")
        } else {
            tok.as_str()
        };
        if candidate.is_empty() {
            continue;
        }
        let p = Path::new(candidate);
        if has_forbidden_win_prefix(candidate, p)
            || is_drive_relative(p)
            || has_parent_dir(p)
            || candidate.contains("../")
            || candidate.contains("..\\")
            || candidate == ".."
        {
            return Some((
                "SECURITY_VIOLATION",
                13,
                format!("Hostile or traversal path token rejected in worker_cmd: {:?}", tok),
            ));
        }
        let looks_like_path = candidate.contains('/')
            || candidate.contains('\\')
            || (candidate.len() >= 2 && candidate.as_bytes()[1] == b':');
        if looks_like_path && !is_confined(p, work_dir) {
            return Some((
                "SECURITY_VIOLATION",
                13,
                format!("Path argument escapes work_dir: {:?}", tok),
            ));
        }
    }

    // 2. Hostile mesh/element size bounds -> Exit 11 (OUT_OF_SCOPE)
    let size_flags = ["--size", "--mesh-size", "--min-size"];
    for (idx, tok) in worker_cmd.iter().enumerate() {
        let mut val_opt: Option<&str> = None;
        if size_flags.contains(&tok.as_str()) {
            val_opt = worker_cmd.get(idx + 1).map(|s| s.as_str());
        } else {
            for fl in &size_flags {
                if let Some(rest) = tok.strip_prefix(&format!("{}=", fl)) {
                    val_opt = Some(rest);
                    break;
                }
            }
        }
        if let Some(v_str) = val_opt {
            match v_str.parse::<f64>() {
                Ok(v) if v.is_finite() && v >= min_mesh_size => {}
                _ => {
                    return Some((
                        "OUT_OF_SCOPE",
                        11,
                        format!(
                            "Hostile parameter {}={} violates min bound {}",
                            tok, v_str, min_mesh_size
                        ),
                    ));
                }
            }
        }
    }
    None
}

pub fn run_worker(
    skill: &str,
    input_file: &Path,
    output_json: &Path,
    work_dir: Option<&Path>,
    min_mesh_size: f64,
    timeout_sec: u64,
    worker_cmd: &[String],
) -> i32 {
    let t0 = Utc::now().to_rfc3339();
    let emit_err = |status: &str,
                    exit_code: i32,
                    reason: String,
                    in_sha: Option<String>,
                    child_rc: Option<i32>|
     -> i32 {
        let rec = json!({
            "schema": "yamrail.isolated_worker_receipt.v1",
            "gate_stage": "ISOLATED_WORKER_IPC",
            "skill": skill,
            "input_sha256": in_sha,
            "child_exit_code": child_rc,
            "status": status,
            "verdict": if exit_code == 13 { "SECURITY_VIOLATION" } else if exit_code == 11 { "OUT_OF_SCOPE" } else { "INCONCLUSIVE" },
            "exit_code": exit_code,
            "violated_rule": status,
            "retryable": exit_code == 11,
            "reasons": [reason],
            "authority_effect": "NONE",
            "canonical_effect": "NONE",
            "human_gate": "NOT_EXECUTED",
            "external_effect_allowed": false
        });
        println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
        exit_code
    };

    let wd: PathBuf = match work_dir {
        Some(w) => w.to_path_buf(),
        None => output_json
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".")),
    };

    // Strict monotonic precedence: SECURITY_VIOLATION (13) FIRST!
    if let Some(why) = hostile_reason(output_json).or_else(|| hostile_reason(input_file)) {
        return emit_err(
            "SECURITY_VIOLATION",
            13,
            format!("Hostile worker path rejected: {}", why),
            None,
            None,
        );
    }
    if !is_confined(output_json, &wd) {
        return emit_err(
            "SECURITY_VIOLATION",
            13,
            format!("Output path escapes work_dir: {}", output_json.display()),
            None,
            None,
        );
    }
    let in_raw = input_file.to_string_lossy();
    if has_forbidden_win_prefix(&in_raw, input_file)
        || is_drive_relative(input_file)
        || has_parent_dir(input_file)
        || (work_dir.is_some() && !is_confined(input_file, &wd))
    {
        return emit_err(
            "SECURITY_VIOLATION",
            13,
            format!("Input path escapes work_dir: {}", input_file.display()),
            None,
            None,
        );
    }
    // Precedence: the path checks above (13) outrank a missing command (12).
    if worker_cmd.is_empty() {
        return emit_err(
            "ERROR",
            12,
            "Missing worker command after '--'".to_string(),
            None,
            None,
        );
    }
    if let Some((st, rc, reason)) = check_hostile_cmd(worker_cmd, &wd, min_mesh_size) {
        return emit_err(st, rc, reason, None, None);
    }

    if !(1..=600).contains(&timeout_sec) {
        return emit_err(
            "ERROR",
            12,
            format!("timeout_sec must be in [1, 600], got {}", timeout_sec),
            None,
            None,
        );
    }

    if output_json.exists() {
        return emit_err(
            "ERROR",
            12,
            format!(
                "Refusing pre-existing stale output_json: {}",
                output_json.display()
            ),
            None,
            None,
        );
    }
    let in_bytes = match read_capped(input_file, MAX_INPUT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            return emit_err(
                "ERROR",
                12,
                format!("Input IPC file unreadable: {}", e.describe()),
                None,
                None,
            )
        }
    };
    let in_sha = sha256_hex(&in_bytes);

    let run = match run_subprocess_isolated(worker_cmd, timeout_sec) {
        Ok(r) => r,
        Err(e) => return emit_err("ERROR", 12, format!("Worker spawn failed: {}", e), Some(in_sha), None),
    };
    if run.timed_out {
        return emit_err(
            "ERROR",
            12,
            format!(
                "Isolated worker timed out after {}s (JobObject process tree reaped)",
                timeout_sec
            ),
            Some(in_sha),
            None,
        );
    }
    if run.exit_code != Some(0) || !output_json.is_file() {
        return emit_err(
            "ERROR",
            12,
            format!(
                "Worker exited {:?} or output JSON missing",
                run.exit_code
            ),
            Some(in_sha),
            run.exit_code,
        );
    }

    let out_bytes = match read_capped(output_json, MAX_RECEIPT_BYTES) {
        Ok(b) => b,
        Err(e) => {
            return emit_err(
                "ERROR",
                12,
                format!("Failed to read output JSON: {}", e.describe()),
                Some(in_sha),
                run.exit_code,
            )
        }
    };
    let out_txt = match std::str::from_utf8(&out_bytes) {
        Ok(s) => s,
        Err(e) => {
            return emit_err(
                "ERROR",
                12,
                format!("Worker output JSON non-UTF8: {}", e),
                Some(in_sha),
                run.exit_code,
            )
        }
    };
    match strict_parse_json(out_txt) {
        Ok(Value::Object(_)) => {}
        Ok(_) => {
            return emit_err(
                "ERROR",
                12,
                "Worker output JSON root must be an object".to_string(),
                Some(in_sha),
                run.exit_code,
            )
        }
        Err(e) => {
            return emit_err(
                "ERROR",
                12,
                format!("Worker output JSON invalid: {}", e),
                Some(in_sha),
                run.exit_code,
            )
        }
    }

    let rec = json!({
        "schema": "yamrail.isolated_worker_receipt.v1",
        "gate_stage": "ISOLATED_WORKER_IPC",
        "skill": skill,
        "input_path": input_file.to_string_lossy().replace('\\', "/"),
        "input_sha256": in_sha,
        "output_path": output_json.to_string_lossy().replace('\\', "/"),
        "output_sha256": sha256_hex(&out_bytes),
        "child_exit_code": 0,
        "status": "OK",
        "verdict": "ACCEPT",
        "exit_code": 0,
        "violated_rule": Value::Null,
        "retryable": false,
        "started_utc": t0,
        "finished_utc": Utc::now().to_rfc3339(),
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": false
    });
    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
    0
}
