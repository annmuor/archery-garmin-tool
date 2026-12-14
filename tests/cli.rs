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
    assert!(String::from_utf8_lossy(&o.stderr).contains("before 1989-12-31"));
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
