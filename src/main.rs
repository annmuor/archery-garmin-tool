use std::path::PathBuf;
use std::process::ExitCode;

use archery_journal::calc::{BowParams, BowType, compute};
use archery_journal::fit::{FIT_EPOCH_UNIX, FitActivity, encode, serial_from_id};
use chrono::DateTime;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(version, about = "Archery Journal")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a test .fit activity for checking the Garmin Connect import.
    FitTest(FitTestArgs),
}

#[derive(Clone, Copy, ValueEnum)]
enum TypeArg {
    Recurve,
    Compound,
}

#[derive(clap::Args)]
struct FitTestArgs {
    #[arg(long = "type", value_enum)]
    bow_type: TypeArg,
    #[arg(long)]
    peak_lb: f64,
    /// Required for compound; ignored for recurve.
    #[arg(long, required_if_eq("bow_type", "compound"))]
    holding_lb: Option<f64>,
    #[arg(long, default_value_t = 28.0)]
    draw_in: f64,
    #[arg(long, default_value_t = 0.0)]
    rig_kg: f64,
    #[arg(long, default_value_t = 15.0)]
    hold_s: f64,
    #[arg(long)]
    shots: u32,
    /// RFC 3339 local start, e.g. 2026-12-14T10:30:00+01:00
    #[arg(long)]
    start: String,
    /// Defaults to one minute per shot.
    #[arg(long)]
    duration_min: Option<u32>,
    /// Session id; the FIT serial number is derived from it.
    #[arg(long, default_value_t = 1)]
    id: u128,
    #[arg(long)]
    out: PathBuf,
}

fn fit_test(a: FitTestArgs) -> Result<(), String> {
    if a.shots == 0 {
        return Err("shots must be at least 1".into());
    }
    let start = DateTime::parse_from_rfc3339(&a.start)
        .map_err(|e| format!("invalid --start (expected RFC 3339): {e}"))?;
    let start_unix = start.timestamp();
    if start_unix <= FIT_EPOCH_UNIX {
        return Err("start time is before 1989-12-31 (FIT epoch)".into());
    }
    let bow_type = match a.bow_type {
        TypeArg::Recurve => BowType::Recurve,
        TypeArg::Compound => BowType::Compound,
    };
    let params = BowParams {
        bow_type,
        peak_lb: a.peak_lb,
        holding_lb: a.holding_lb.unwrap_or(a.peak_lb),
        draw_length_in: a.draw_in,
        rig_kg: a.rig_kg,
        hold_s: a.hold_s,
    };
    let r = compute(&params, a.shots);
    let duration_s = a.duration_min.unwrap_or(a.shots).saturating_mul(60);
    let activity = FitActivity {
        start_unix,
        utc_offset_min: start.offset().local_minus_utc() / 60,
        duration_s,
        kcal: r.kcal,
        created_unix: start_unix,
        serial: serial_from_id(a.id),
    };
    std::fs::write(&a.out, encode(&activity))
        .map_err(|e| format!("cannot write {}: {e}", a.out.display()))?;

    println!("{} kcal ({:.2} exact)", r.kcal, r.kcal_exact);
    println!("{:.0} lb drawn", r.total_drawn_lb);
    println!("hold {:.0} s @ {} lb", r.hold_seconds, r.holding_lb);
    println!("rig  {:.0} s @ {} kg", r.hold_seconds, r.rig_kg);
    println!("duration {} min -> {}", duration_s / 60, a.out.display());
    Ok(())
}

fn main() -> ExitCode {
    match Cli::parse().cmd {
        Cmd::FitTest(a) => match fit_test(a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
    }
}
