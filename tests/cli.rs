use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_archery-journal"))
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aj-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    let _ = std::fs::remove_file(&p);
    p
}

fn run(args: &[&str]) -> Output {
    // Temp files live under temp_dir()/aj-cli-<pid>; removed by the OS tmp cleaner.
    bin().arg("fit-test").args(args).output().unwrap()
}

#[test]
fn writes_decodable_file() {
    let out = tmp("compound.fit");
    let o = run(&[
        "--type",
        "compound",
        "--peak-lb",
        "60",
        "--holding-lb",
        "12",
        "--rig-kg",
        "4",
        "--shots",
        "120",
        "--start",
        "2026-12-14T10:30:00+01:00",
        "--out",
        out.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(stdout.contains("21 kcal"), "{stdout}");
    assert!(stdout.contains("7200 lb"), "{stdout}");
    let recs = fitparser::from_bytes(&std::fs::read(&out).unwrap()).unwrap();
    let cal = recs
        .iter()
        .find(|r| r.kind() == fitparser::profile::MesgNum::Session)
        .unwrap()
        .fields()
        .iter()
        .find(|f| f.name() == "total_calories")
        .unwrap()
        .value()
        .clone();
    assert_eq!(cal, fitparser::Value::UInt16(21));
}

#[test]
fn rejects_zero_shots() {
    let out = tmp("zero.fit");
    let o = run(&[
        "--type",
        "recurve",
        "--peak-lb",
        "40",
        "--shots",
        "0",
        "--start",
        "2026-12-14T10:30:00+01:00",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("shots must be at least 1"));
    assert!(!out.exists());
}

#[test]
fn rejects_pre_fit_epoch() {
    let out = tmp("old.fit");
    let o = run(&[
        "--type",
        "recurve",
        "--peak-lb",
        "40",
        "--shots",
        "10",
        "--start",
        "1980-01-01T00:00:00Z",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("outside the FIT date range"));
    assert!(!out.exists());
}

#[test]
fn compound_requires_holding() {
    let out = tmp("noholding.fit");
    let o = run(&[
        "--type",
        "compound",
        "--peak-lb",
        "60",
        "--shots",
        "10",
        "--start",
        "2026-12-14T10:30:00+01:00",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(!out.exists());
}

/// Runs a valid compound session with `overrides` replacing the defaults;
/// expects a clean refusal (exit 1) and no file.
fn refuses(overrides: &[(&str, &str)], name: &str) {
    let out = tmp(name);
    let p = out.to_str().unwrap().to_string();
    let mut opts: Vec<(&str, String)> = [
        ("--type", "compound"),
        ("--peak-lb", "60"),
        ("--holding-lb", "12"),
        ("--shots", "10"),
        ("--start", "2026-12-14T10:30:00+01:00"),
    ]
    .iter()
    .map(|&(k, v)| (k, v.to_string()))
    .collect();
    for &(k, v) in overrides {
        match opts.iter_mut().find(|(ok, _)| *ok == k) {
            Some(slot) => slot.1 = v.to_string(),
            None => opts.push((k, v.to_string())),
        }
    }
    let mut args: Vec<String> = opts.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    args.push(format!("--out={p}"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = run(&args);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{overrides:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.exists(), "{overrides:?} wrote a file");
}

#[test]
fn refuses_bad_inputs_without_panicking() {
    refuses(&[("--peak-lb", "-40")], "neg.fit");
    refuses(&[("--peak-lb", "NaN")], "nan.fit");
    refuses(&[("--holding-lb", "70")], "hold.fit");
    refuses(&[("--duration-min", "0")], "dur0.fit");
    refuses(&[("--duration-min", "100000000")], "durbig.fit");
    refuses(&[("--start", "2200-01-01T00:00:00Z")], "y2200.fit");
    refuses(&[("--start", "1990-01-01T00:00:00Z")], "y1990.fit");
}
