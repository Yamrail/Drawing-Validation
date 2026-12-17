//! `dxf-gate` — YamRail / SIEVE Rust edition single-binary DXF quarantine gate.

#![deny(unsafe_code)] // unsafe is confined to two Windows FFI sites (pathguard.rs, process_job.rs), each with #[allow] and a SAFETY note

mod cad_quarantine;
mod calc;
mod dxf_profile;
mod dxf_repair;
mod exitcode;
mod gate;
mod geom;
mod pathguard;
mod process_job;
mod release_gate;
mod strict_json;
mod worker;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "dxf-gate",
    version = "0.3.0",
    about = "YamRail / SIEVE Rust Edition single-binary 3-stage serial gate & SLM deterministic solvers"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Gate 1 (Ingress): Pre-LLM UTF-8/LF/NUL/JSON/STEP/DXF/STL/JWW quarantine & input_sha256
    GeomPrecheck {
        input_file: PathBuf,
        #[arg(long, default_value = "auto", value_parser = ["auto", "text", "json", "step", "dxf", "stl", "jww"])]
        kind: String,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Gate 1 (Ingress): deterministic quarantine of hidden text in JWW (v700) and free comments in SFC/P21 (stage 1)
    CadQuarantine {
        input_file: PathBuf,
        #[arg(long, default_value = "auto", value_parser = ["auto", "jww", "sfc", "p21"])]
        format: String,
        #[arg(long)]
        json_out: Option<PathBuf>,
        #[arg(long)]
        text_out: Option<PathBuf>,
    },
    /// Gate 2 + Gate 3: Pravda v0.5 HOLD hook + sieve.gate.v1 fail-closed wrapper
    Gate {
        #[arg(long)]
        gate_id: String,
        #[arg(long)]
        source_skill: String,
        #[arg(long)]
        source_commit: String,
        #[arg(
            long,
            default_value = "generic_json",
            value_parser = ["generic_json", "cfd-simulation-setup", "engineering-calc-report", "cadsmith-text-to-cad", "quick-fea"]
        )]
        adapter: String,
        #[arg(long, default_value_t = 30, allow_negative_numbers = true)]
        timeout: i64,
        #[arg(long = "evidence-artifact")]
        evidence_artifacts: Vec<PathBuf>,
        #[arg(long = "forbidden-key")]
        forbidden_keys: Vec<String>,
        #[arg(long)]
        geom_receipt: Option<PathBuf>,
        #[arg(long)]
        input_file: Option<PathBuf>,
        #[arg(long)]
        pre_gate_receipt: Option<PathBuf>,
        #[arg(long)]
        human_override_token: Option<String>,
        #[arg(long = "parent-receipt")]
        parent_receipts: Vec<PathBuf>,
        #[arg(long)]
        json_out: Option<PathBuf>,
        #[arg(last = true)]
        child_cmd: Vec<String>,
    },
    /// Isolated file-IPC worker runner for GPL/LGPL solvers (TC-COMB-05 + JobObject)
    WorkerRun {
        #[arg(long)]
        skill: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output_json: PathBuf,
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 1e-4)]
        min_mesh_size: f64,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        #[arg(last = true)]
        worker_cmd: Vec<String>,
    },
    /// Pure-Rust SLM lightweight deterministic solvers (zero external kernels)
    Calc {
        #[command(subcommand)]
        solver: CalcSolvers,
    },
    /// Deterministic fail-closed DXF symbol-name repair (CDR) for a single file
    Repair {
        input_file: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Deterministic fail-closed DXF symbol-name repair (CDR) for a directory of DXFs
    RepairBatch {
        input_dir: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        receipt: Option<PathBuf>,
    },
    /// Shared-index 10-bit release-gate evaluator (Python/Rust 4,096-state parity)
    ReleaseGateEval {
        #[arg(long, default_value = "dxf")]
        format: String,
        #[arg(long, default_value = "0x3ff")]
        observed_mask: String,
        #[arg(long, default_value_t = false)]
        stage1_out_of_scope: bool,
        #[arg(long, default_value_t = false)]
        dump_matrix: bool,
    },
    /// Non-destructive DXF repair + lossless decimal invariance + bit-plumbing release
    RepairRelease {
        input_file: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CalcSolvers {
    /// Worst-case / RSS / deterministic-seed Monte Carlo tolerance stack-up
    ToleranceStackup { input_json: PathBuf },
    /// Shaft / bolt / spring static safety factor verification
    MachineSizing { input_json: PathBuf },
    /// Dimensional unit consistency & safety margin (ms >= 0) check
    MarginCheck { input_json: PathBuf },
}

/// A usage error never exits with clap's default `2` and never goes unrecorded: it is an
/// `INCONCLUSIVE` (12) outcome with a machine-readable record on stdout.
fn usage_error(e: clap::Error) -> ExitCode {
    let full = e.to_string();
    let first = full.lines().next().unwrap_or("usage error").to_string();
    eprintln!("{}", full.trim_end());
    let rec = serde_json::json!({
        "schema": "yamrail.cli_usage_error.v1",
        "gate_stage": "CLI_USAGE",
        "verdict": "INCONCLUSIVE",
        "exit_code": 12,
        "violated_rule": "USAGE_ERROR",
        "retryable": false,
        "reasons": [first],
        "authority_effect": "NONE",
        "canonical_effect": "NONE",
        "human_gate": "NOT_EXECUTED",
        "external_effect_allowed": false
    });
    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
    ExitCode::from(12)
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = e.print();
                return ExitCode::from(0);
            }
            return usage_error(e);
        }
    };
    let code = match cli.command {
        Commands::GeomPrecheck {
            input_file,
            kind,
            json_out,
        } => geom::run_geom_precheck(&input_file, &kind, json_out.as_deref()),
        Commands::CadQuarantine {
            input_file,
            format,
            json_out,
            text_out,
        } => cad_quarantine::run_cad_quarantine(&input_file, &format, json_out.as_deref(), text_out.as_deref()),
        Commands::Gate {
            gate_id,
            source_skill,
            source_commit,
            adapter,
            timeout,
            evidence_artifacts,
            forbidden_keys,
            geom_receipt,
            input_file,
            pre_gate_receipt,
            human_override_token,
            parent_receipts,
            json_out,
            child_cmd,
        } => gate::run_gate_cli(gate::GateArgs {
            gate_id,
            source_skill,
            source_commit,
            adapter,
            timeout_sec: timeout,
            evidence_artifacts,
            forbidden_keys,
            geom_receipt,
            input_file,
            pre_gate_receipt,
            human_override_token,
            parent_receipts,
            json_out,
            child_cmd,
        }),
        Commands::WorkerRun {
            skill,
            input,
            output_json,
            work_dir,
            min_mesh_size,
            timeout,
            worker_cmd,
        } => worker::run_worker(
            &skill,
            &input,
            &output_json,
            work_dir.as_deref(),
            min_mesh_size,
            timeout,
            &worker_cmd,
        ),
        Commands::Calc { solver } => match solver {
            CalcSolvers::ToleranceStackup { input_json } => {
                calc::run_tolerance_stackup(&input_json)
            }
            CalcSolvers::MachineSizing { input_json } => calc::run_machine_sizing(&input_json),
            CalcSolvers::MarginCheck { input_json } => calc::run_margin_check(&input_json),
        },
        Commands::Repair {
            input_file,
            out,
            receipt,
        } => dxf_repair::run_repair_cli(&input_file, &out, receipt.as_deref()),
        Commands::RepairBatch {
            input_dir,
            out_dir,
            receipt,
        } => dxf_repair::run_repair_batch_cli(&input_dir, &out_dir, receipt.as_deref()),
        Commands::ReleaseGateEval {
            format,
            observed_mask,
            stage1_out_of_scope,
            dump_matrix,
        } => release_gate::run_release_gate_eval_cli(
            &format,
            &observed_mask,
            stage1_out_of_scope,
            dump_matrix,
        ),
        Commands::RepairRelease {
            input_file,
            out_dir,
            json_out,
        } => release_gate::run_repair_release_cli(&input_file, &out_dir, json_out.as_deref()),
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

#[cfg(test)]
mod tests {
    use super::strict_json::{
        redact_key_id, scan_bytes_for_leaks, scan_text_uescapes_for_leaks, strict_parse_json,
    };

    #[test]
    fn rejects_duplicate_keys_without_echoing_secret() {
        let raw = r#"{"BLIND_REFERENCE_KEY": 1, "BLIND_REFERENCE_KEY": 2}"#;
        let err = strict_parse_json(raw).expect_err("duplicate key must fail");
        assert!(!err.contains("BLIND_REFERENCE_KEY"));
    }

    #[test]
    fn rejects_nan_and_overflow_float() {
        assert!(strict_parse_json(r#"{"ms": NaN}"#).is_err());
        assert!(strict_parse_json(r#"{"ms": 1e999}"#).is_err());
    }

    #[test]
    fn detects_utf16le_and_uescape_leaks_with_redaction() {
        let keys = vec!["BLIND_REFERENCE_KEY".to_string()];
        let u16le: Vec<u8> = "x BLIND_REFERENCE_KEY y"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let hits = scan_bytes_for_leaks(&u16le, "art", &keys);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].contains("BLIND_REFERENCE_KEY"));
        assert!(hits[0].contains(&redact_key_id("BLIND_REFERENCE_KEY")));

        let esc_hits =
            scan_text_uescapes_for_leaks(r#"{"k": "BLIND\u005fREFERENCE\u005fKEY"}"#, "std", &keys);
        assert_eq!(esc_hits.len(), 1);
        assert!(!esc_hits[0].contains("BLIND_REFERENCE_KEY"));
    }
}
