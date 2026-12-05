//! `dxf-gate` — YamRail / SIEVE Rust Edition Single-Binary SLM Capability Extension Unit.

mod calc;
mod dxf_profile;
mod dxf_repair;
mod gate;
mod geom;
mod process_job;
mod strict_json;
mod worker;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "dxf-gate",
    version = "0.1.0",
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
        #[arg(long, default_value = "auto")]
        kind: String,
        #[arg(long)]
        json_out: Option<PathBuf>,
    },
    /// Gate 2 + Gate 3: Pravda v0.5 HOLD hook + sieve.gate.v1 fail-closed wrapper
    Gate {
        #[arg(long)]
        gate_id: String,
        #[arg(long)]
        source_skill: String,
        #[arg(long)]
        source_commit: String,
        #[arg(long, default_value = "generic_json")]
        adapter: String,
        #[arg(long, default_value_t = 30)]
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
        #[arg(last = true, required = true)]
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
        #[arg(last = true, required = true)]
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::GeomPrecheck {
            input_file,
            kind,
            json_out,
        } => geom::run_geom_precheck(&input_file, &kind, json_out.as_deref()),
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
