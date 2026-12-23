use std::path::PathBuf;
use std::process::ExitCode;

use archery_journal::calc::{BowParams, BowType, compute};
use archery_journal::fit::{FitActivity, encode, serial_from_id};
use archery_journal::garmin::{GarminApi, GarminClient, SignIn, SignInPath, UploadOutcome};
use archery_journal::store::Store;
use archery_journal::web;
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
    /// Run the web server.
    Serve(ServeArgs),
    /// Check Garmin sign-in, token refresh and upload against a real account.
    GarminGate(GarminGateArgs),
}

#[derive(clap::Args)]
struct ServeArgs {
    #[arg(long, env = "AJ_LISTEN", default_value = "127.0.0.1:8080")]
    listen: String,
    #[arg(long, env = "AJ_DB", default_value = "archery-journal.redb")]
    db: PathBuf,
    /// Public URL as browsers see it, e.g. https://aj.example.org
    #[arg(long, env = "AJ_ORIGIN")]
    origin: String,
    /// Code new users must enter to sign up.
    #[arg(long, env = "AJ_INVITE_CODE", hide_env_values = true)]
    invite_code: String,
}

fn serve(a: ServeArgs) -> Result<(), String> {
    // Logging guard: deliberately no env-filter / debug level. At debug,
    // reqwest and hyper log request URLs, and Garmin's sign-in redirects carry
    // sign-in tickets in theirs. If a filter is ever added, pin
    // `reqwest=warn,hyper=warn` in it.
    tracing_subscriber::fmt().with_target(false).init();
    let store = Store::open(&a.db).map_err(|e| e.to_string())?;
    let n = web::prepare_store(&store).map_err(|e| e.to_string())?;
    if n > 0 {
        tracing::info!("marked {n} interrupted Garmin uploads");
    }
    let state = web::new_state(store.clone(), &a.origin, &a.invite_code)?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let gc_state = state.clone();
    rt.block_on(async move {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
            loop {
                tick.tick().await;
                match store.gc(web::now_unix()) {
                    Ok(n) if n > 0 => tracing::info!("gc removed {n} expired records"),
                    Ok(_) => {}
                    Err(e) => tracing::error!("gc: {e}"),
                }
                let n = web::garmin::purge_mfa(&gc_state, web::now_unix());
                if n > 0 {
                    tracing::info!("gc removed {n} expired Garmin 2FA sign-ins");
                }
            }
        });
        let listener = tokio::net::TcpListener::bind(&a.listen)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", a.listen))?;
        tracing::info!("listening on {} for {}", a.listen, a.origin);
        axum::serve(listener, web::app(state))
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| e.to_string())
    })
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
    params.validate()?;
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
    activity.validate()?;
    std::fs::write(&a.out, encode(&activity))
        .map_err(|e| format!("cannot write {}: {e}", a.out.display()))?;

    println!("{} kcal ({:.2} exact)", r.kcal, r.kcal_exact);
    println!("{:.0} lb drawn", r.total_drawn_lb);
    println!("hold {:.0} s @ {} lb", r.hold_seconds, r.holding_lb);
    println!("rig  {:.0} s @ {} kg", r.hold_seconds, r.rig_kg);
    println!("duration {} min -> {}", duration_s / 60, a.out.display());
    Ok(())
}

#[derive(clap::Args)]
struct GarminGateArgs {
    #[arg(long)]
    email: String,
    /// The .fit file to upload.
    #[arg(long, default_value = "gate-archery.fit")]
    fit: PathBuf,
    /// Write the tokens here (keep it outside the repo), for repeat runs.
    #[arg(long)]
    save_tokens: Option<PathBuf>,
    /// Sign-in flow to try.
    #[arg(long, value_enum, default_value_t = PathArg::Auto)]
    path: PathArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum PathArg {
    Mobile,
    Portal,
    Auto,
}

fn read_line(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let mut s = String::new();
    std::io::stdin()
        .read_line(&mut s)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    // Only the line ending goes; passwords may have spaces.
    s.truncate(s.trim_end_matches(['\r', '\n']).len());
    Ok(s)
}

fn garmin_gate(a: GarminGateArgs) -> Result<(), String> {
    use std::io::IsTerminal;
    let password = zeroize::Zeroizing::new(if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Garmin password: ")
            .map_err(|e| format!("cannot read password: {e}"))?
    } else {
        read_line("")?
    });
    let fit = std::fs::read(&a.fit).map_err(|e| format!("cannot read {}: {e}", a.fit.display()))?;
    let client = GarminClient::new()?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let path = match a.path {
            PathArg::Mobile => SignInPath::Mobile,
            PathArg::Portal => SignInPath::Portal,
            PathArg::Auto => SignInPath::Auto,
        };
        let mut trace = Vec::new();
        let r = client
            .sign_in_via(path, &a.email, &password, &mut trace)
            .await;
        drop(password); // not needed past the sign-in request
        for line in &trace {
            eprintln!("{line}");
        }
        let tokens = match r.map_err(|e| e.to_string())? {
            SignIn::Done(t) => t,
            SignIn::NeedsMfa(p) => {
                let code = read_line("Garmin 2FA code: ")?;
                client
                    .submit_mfa(p, code.trim())
                    .await
                    .map_err(|e| e.to_string())?
            }
        };
        println!("signed in");
        let tokens = client.refresh(&tokens).await.map_err(|e| e.to_string())?;
        println!("refreshed");
        if let Some(path) = &a.save_tokens {
            save_tokens(
                path,
                &serde_json::to_vec(&tokens).map_err(|e| e.to_string())?,
            )?;
        }
        let name = a
            .fit
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("activity.fit");
        match client
            .upload(&tokens, name, fit)
            .await
            .map_err(|e| e.to_string())?
        {
            UploadOutcome::Uploaded {
                activity_id: Some(id),
            } => println!("uploaded (activity {id})"),
            UploadOutcome::Uploaded { activity_id: None } => {
                println!("uploaded (activity pending)")
            }
            UploadOutcome::Duplicate { .. } => println!("duplicate"),
        }
        Ok(())
    })
}

fn save_tokens(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn main() -> ExitCode {
    let r = match Cli::parse().cmd {
        Cmd::FitTest(a) => fit_test(a),
        Cmd::Serve(a) => serve(a),
        Cmd::GarminGate(a) => garmin_gate(a),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
