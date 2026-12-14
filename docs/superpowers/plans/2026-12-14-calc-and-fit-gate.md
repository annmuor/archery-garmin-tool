# Calculation + FIT Import Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Track the tasks as `bd` issues (project rule); the checkboxes are only the plan's structure.

**Goal:** Build the bow-work calculation and a minimal FIT activity encoder, plus a CLI command that writes a test `.fit` file the user imports into Garmin Connect. This is the go/no-go gate; the web app is planned separately afterwards.

**Architecture:** One Cargo package `archery-journal` with a library (`calc`, `fit` modules) and a binary. The binary has one subcommand for now, `fit-test`; the web server will be added to the same binary in the next plan. The calc and fit modules are pure functions with no I/O, so the server can reuse them unchanged.

**Tech Stack:** Rust 1.100 (edition 2024), `clap` (derive) for the CLI, `chrono` for RFC 3339 parsing; dev-dependency `fitparser = "0.12"` for decoding in tests. No CRC crate: FIT uses its own CRC-16 (given below).

**Spec:** `docs/superpowers/specs/2026-12-14-archery-journal-design.md` (sections "Calculation model" and "FIT export")

## Global Constraints

- All calculation internals in SI units; constants in one place (`src/calc.rs`).
- Constants: k_recurve = 0.5, k_compound = 0.75, η = 0.25, c = 0.15 W/N, R = 2, g = 9.81, 4184 J/kcal.
- Brace height constant per type: recurve 8.5", compound 7". Defaults: draw length 28", hold time 15 s.
- For recurve the holding weight equals the peak weight (any separately supplied holding weight is ignored).
- kcal shown and written to FIT is rounded to a whole number.
- FIT: sport = archery (79; was training (10) until the gate showed it as Strength Training), sub_sport = generic (0), manufacturer = development (255), file type = activity (4).
- FIT file is deterministic: same input gives the same bytes. `time_created` = session created time; serial number from the session id.
- No personal data anywhere: no names, no body weight.

## Review Focus

1. Draw length shorter than or equal to the brace height → the draw energy would be negative; it must be clamped to 0, never negative kcal. (Test in Task 1.)
2. Negative UTC offsets (e.g. −300 for New York) → `local_timestamp` = UTC − 5 h, not wrapped or panicked. (Test in Task 2.)
3. Two sessions with identical bow, shots and start but different ids → files differ in the serial number (Garmin must not treat them as duplicates); the same id → byte-identical file. (Test in Task 2.)
4. Shots = 0, or a start time before the FIT epoch (1989-12-31) → the CLI refuses with a clear message instead of writing a broken file. (Test in Task 3.)
5. A recurve given a holding weight different from the peak → calculated with the peak weight. (Test in Task 1.)

---

### Task 1: Project scaffold + calculation module

**Files:**
- Create: `Cargo.toml`, `.gitignore` (`/target`, `*.fit`), `src/lib.rs` (`pub mod calc; pub mod fit;`, fit as an empty module for now), `src/calc.rs`
- Test: unit tests inside `src/calc.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Produces:
  ```rust
  pub const LB_TO_N: f64 = 4.448_221_615;
  pub const INCH_TO_M: f64 = 0.0254;
  pub enum BowType { Recurve, Compound }          // derive Debug, Clone, Copy, PartialEq, Eq
  pub struct BowParams {                           // derive Debug, Clone, PartialEq
      pub bow_type: BowType,
      pub peak_lb: f64,
      pub holding_lb: f64,      // ignored for Recurve
      pub draw_length_in: f64,
      pub rig_kg: f64,
      pub hold_s: f64,
  }
  pub struct SessionResult {                       // derive Debug, Clone, PartialEq
      pub kcal_exact: f64,
      pub kcal: u16,            // kcal_exact rounded, saturating at u16::MAX
      pub total_drawn_lb: f64,  // shots × peak_lb
      pub hold_seconds: f64,    // shots × hold_s (time at holding weight and time holding the rig)
      pub holding_lb: f64,      // effective holding weight used (peak for recurve)
      pub rig_kg: f64,
  }
  pub fn per_shot_joules(p: &BowParams) -> f64;
  pub fn compute(p: &BowParams, shots: u32) -> SessionResult;
  ```

- [ ] **Step 1: `cargo init --lib --name archery-journal`, then add the `[[bin]]` target later in Task 3.** Set edition 2024. Commit nothing yet.

- [ ] **Step 2: Write failing tests in `src/calc.rs`**

```rust
fn recurve40() -> BowParams { BowParams { bow_type: BowType::Recurve, peak_lb: 40.0, holding_lb: 40.0, draw_length_in: 28.0, rig_kg: 0.0, hold_s: 15.0 } }
fn compound60() -> BowParams { BowParams { bow_type: BowType::Compound, peak_lb: 60.0, holding_lb: 12.0, draw_length_in: 28.0, rig_kg: 4.0, hold_s: 15.0 } }

#[test] fn recurve_anchor() { let j = per_shot_joules(&recurve40()); assert!((j / 4184.0 - 0.1378).abs() < 0.001); }
#[test] fn compound_anchor() { let r = compute(&compound60(), 120); assert!((r.kcal_exact / 120.0 - 0.1730).abs() < 0.001); assert_eq!(r.kcal, 21); }
#[test] fn recurve_with_rig_anchor() { let mut p = recurve40(); p.rig_kg = 2.5; assert!((per_shot_joules(&p) / 4184.0 - 0.1642).abs() < 0.001); }
#[test] fn recurve_ignores_holding_weight() { let mut p = recurve40(); p.holding_lb = 10.0; assert_eq!(per_shot_joules(&p), per_shot_joules(&recurve40())); assert_eq!(compute(&p, 1).holding_lb, 40.0); }
#[test] fn short_draw_clamps_to_zero_draw_energy() { let mut p = recurve40(); p.draw_length_in = 8.0; p.hold_s = 0.0; assert_eq!(per_shot_joules(&p), 0.0); }
#[test] fn load_figures() { let r = compute(&recurve40(), 120); assert_eq!(r.total_drawn_lb, 4800.0); assert_eq!(r.hold_seconds, 1800.0); }
#[test] fn zero_shots_is_zero() { assert_eq!(compute(&recurve40(), 0).kcal, 0); }
```

- [ ] **Step 3: Run `cargo test calc` — expect compile failure (items not defined).**

- [ ] **Step 4: Implement `src/calc.rs`.** Formula exactly as in the spec: `E_draw = k × F_peak × max(L − B, 0) / η`, `E_hold = c × (F_hold + R × m_rig × g) × t_hold`, with F_hold = F_peak for Recurve. Constants as private `const`s at the top of the file.

- [ ] **Step 5: Run `cargo test calc` — all 7 pass. Run `cargo clippy -- -D warnings` — clean.**

- [ ] **Step 6: Commit** `feat: bow-work calculation model`.

### Task 2: Minimal FIT activity encoder

**Files:**
- Modify: `Cargo.toml` (dev-dependency `fitparser = "0.12"`)
- Create: `src/fit.rs`
- Test: unit tests inside `src/fit.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct FitActivity {
      pub start_unix: i64,        // UTC seconds since the Unix epoch
      pub utc_offset_min: i32,    // local offset at start, e.g. 60 or -300
      pub duration_s: u32,
      pub kcal: u16,
      pub created_unix: i64,      // session created_at, UTC
      pub serial: u32,            // derived from session id; must be non-zero
  }
  pub fn serial_from_id(id: u128) -> u32;           // low 32 bits, 0 mapped to 1
  pub fn encode(a: &FitActivity) -> Vec<u8>;
  pub fn fit_crc16(crc: u16, bytes: &[u8]) -> u16;  // running CRC
  ```

FIT layout decisions (the implementer cannot guess these; all little-endian):

- FIT time = Unix time − 631_065_600. `encode` may assume times are after the FIT epoch (the CLI checks).
- 14-byte header: `[14, 0x20, profile_version u16 = 2100, data_size u32, b".FIT", header_crc u16]`. Append the file CRC (u16, over header + data) at the end.
- Each message: a definition record (header byte `0x40 | local`, reserved 0, architecture 0, global number u16, field count, then `(field_num, size, base_type)` triples), then data records (header byte `local`). Use a distinct local number per message type (0–6), defining each once.
- Base types: enum `0x00` (1 byte), uint16 `0x84`, uint32 `0x86`, uint32z `0x8C`.
- Messages in this order, with t0 = start, t1 = start + duration:

| Message (global #) | Fields `num:type = value` |
|---|---|
| file_id (0) | 0:enum = 4 (activity), 1:u16 = 255, 2:u16 = 1 (product), 3:u32z = serial, 4:u32 = created |
| event (21) | 253:u32 = t0, 0:enum = 0 (timer), 1:enum = 0 (start) |
| record (20) | 253:u32 = t0 |
| record (20) | 253:u32 = t1 |
| event (21) | 253:u32 = t1, 0:enum = 0 (timer), 1:enum = 4 (stop_all) |
| lap (19) | 253:u32 = t1, 0:enum = 9 (lap), 1:enum = 1 (stop), 2:u32 = t0, 7:u32 = duration×1000, 8:u32 = duration×1000, 11:u16 = kcal, 25:enum = 10, 39:enum = 0 |
| session (18) | 253:u32 = t1, 0:enum = 8 (session), 1:enum = 1 (stop), 2:u32 = t0, 5:enum = 10 (training), 6:enum = 0 (generic), 7:u32 = duration×1000, 8:u32 = duration×1000, 11:u16 = kcal, 25:u16 = 0 (first_lap_index), 26:u16 = 1 (num_laps) |
| activity (34) | 253:u32 = t1, 0:u32 = duration×1000, 1:u16 = 1 (num_sessions), 2:enum = 0 (manual), 3:enum = 26 (activity), 4:enum = 1 (stop), 5:u32 = t1 + offset×60 (local_timestamp) |

CRC-16 algorithm (from the FIT SDK; the signature does not determine it):

```rust
const T: [u16; 16] = [0x0000,0xCC01,0xD801,0x1400,0xF001,0x3C00,0x2800,0xE401,
                      0xA001,0x6C00,0x7800,0xB401,0x5000,0x9C01,0x8801,0x4400];
for &b in bytes {
    let mut tmp = T[(crc & 0xF) as usize]; crc = (crc >> 4) & 0x0FFF; crc ^= tmp ^ T[(b & 0xF) as usize];
    tmp = T[(crc & 0xF) as usize];        crc = (crc >> 4) & 0x0FFF; crc ^= tmp ^ T[((b >> 4) & 0xF) as usize];
}
```

- [ ] **Step 1: Write failing tests**

```rust
fn sample() -> FitActivity { FitActivity { start_unix: 1_765_704_600 /* 2025-12-14 09:30Z */, utc_offset_min: 60, duration_s: 7200, kcal: 21, created_unix: 1_765_712_000, serial: 42 } }

#[test] fn crc_of_empty_is_zero() { assert_eq!(fit_crc16(0, &[]), 0); }
#[test] fn file_crc_checks_out() { let b = encode(&sample()); assert_eq!(fit_crc16(0, &b), 0); }   // CRC over whole file incl. trailing CRC = 0
#[test] fn decodes_with_fitparser() {
    let b = encode(&sample());
    let recs = fitparser::from_bytes(&b).expect("valid FIT");
    // find session: total_calories = 21, sport = "training", total_elapsed_time = 7200.0
    // find activity: num_sessions = 1, local_timestamp = t1 + 3600
    // find file_id: serial_number = 42
}
#[test] fn negative_offset_local_timestamp() { let mut a = sample(); a.utc_offset_min = -300; /* decode; activity.local_timestamp == t1 − 18000 in FIT time */ }
#[test] fn deterministic_bytes() { assert_eq!(encode(&sample()), encode(&sample())); }
#[test] fn different_serial_different_bytes() { let mut a = sample(); a.serial = 43; assert_ne!(encode(&a), encode(&sample())); }
#[test] fn serial_never_zero() { assert_eq!(serial_from_id(1u128 << 64), 1); assert_eq!(serial_from_id(7), 7); }
```

Write the commented assertions as real code against `fitparser`'s `FitDataRecord::kind()` and `fields()` (match field by `name()` and compare `value()`).

- [ ] **Step 2: Run `cargo test fit` — expect compile failure.**

- [ ] **Step 3: Implement `src/fit.rs`** per the table above. One small private writer helper per base type is enough; no general FIT library.

- [ ] **Step 4: Run `cargo test` — all pass; `cargo clippy -- -D warnings` clean.**

- [ ] **Step 5: Commit** `feat: minimal deterministic FIT activity encoder`.

### Task 3: `fit-test` CLI command and the Garmin import gate

**Files:**
- Modify: `Cargo.toml` (dependencies `clap = { version = "4", features = ["derive"] }`, `chrono`; `[[bin]] name = "archery-journal"`)
- Create: `src/main.rs`
- Test: `tests/cli.rs` (runs the built binary via `env!("CARGO_BIN_EXE_archery-journal")`)

**Interfaces:**
- Consumes: `calc::{BowParams, BowType, compute}`, `fit::{FitActivity, encode, serial_from_id}`
- Produces: the command
  ```
  archery-journal fit-test --type <recurve|compound> --peak-lb <f64> [--holding-lb <f64>]
      [--draw-in 28] [--rig-kg 0] [--hold-s 15] --shots <u32>
      --start <RFC3339, e.g. 2026-12-14T10:30:00+01:00> [--duration-min <shots × 1>]
      [--id <u128, default 1>] --out <path>
  ```
  It prints the kcal and the three load figures, and writes the file. The offset in `--start` becomes `utc_offset_min`; `created_unix` = start time (fine for the test file).

- [ ] **Step 1: Write failing tests in `tests/cli.rs`:**
  - `writes_decodable_file`: compound 60/12 lb, rig 4 kg, 120 shots, start `2026-12-14T10:30:00+01:00` → exit 0, stdout contains `21 kcal` and `7200 lb`, the file decodes with `fitparser` and session.total_calories = 21.
  - `rejects_zero_shots`: `--shots 0` → non-zero exit, stderr contains `shots must be at least 1`, no file written.
  - `rejects_pre_fit_epoch`: `--start 1980-01-01T00:00:00Z` → non-zero exit, stderr contains `before 1989-12-31`.
  - `compound_requires_holding`: `--type compound` without `--holding-lb` → non-zero exit.

- [ ] **Step 2: Run `cargo test --test cli` — expect failures.**

- [ ] **Step 3: Implement `src/main.rs`** with a clap `Subcommand` enum (one variant `FitTest` now; the server variant comes in the next plan).

- [ ] **Step 4: Run `cargo test` (everything) and `cargo clippy --all-targets -- -D warnings` — all pass.**

- [ ] **Step 5: Commit** `feat: fit-test command for Garmin import check`.

- [ ] **Step 6: Generate the gate files.**
  ```
  cargo run --release -- fit-test --type compound --peak-lb 60 --holding-lb 12 --rig-kg 4 --shots 120 --start <today, 10:30 local> --id 1 --out gate-compound.fit
  cargo run --release -- fit-test --type recurve --peak-lb 40 --shots 120 --start <today, 14:00 local> --id 2 --out gate-recurve.fit
  ```

- [ ] **Step 7: GATE — the user imports both files** at Garmin Connect web → Import Data, and reports:
  1. Both accepted? 2. Activity shows ≈21 kcal / the recurve kcal? 3. Daily calories go up by that amount? 4. Date, time and duration correct in the local time zone? 5. How "training" displays (name, icon).
  Re-import `gate-compound.fit` once more: Garmin should report it as a duplicate.
  If a file is rejected: add a `device_info` (23) message and per-minute `record` messages, regenerate, retry. Record the outcome with `bd remember`. Only after a pass does the web-app plan get written.
