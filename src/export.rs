//! Stored sessions → FIT files and zips.

use std::collections::HashMap;
use std::io::{Cursor, Write};

use chrono::{Datelike, NaiveDateTime, Timelike};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::fit::{FitActivity, serial_from_id};
use crate::model::Session;

pub fn activity(s: &Session) -> FitActivity {
    FitActivity {
        start_unix: s.start_unix,
        utc_offset_min: s.utc_offset_min,
        duration_s: s.duration_s,
        kcal: s.result.kcal,
        created_unix: s.created_unix,
        serial: serial_from_id(s.id),
    }
}

/// The session's start in its own local time.
pub fn local_start(s: &Session) -> NaiveDateTime {
    chrono::DateTime::from_timestamp(s.start_unix + i64::from(s.utc_offset_min) * 60, 0)
        .unwrap_or_default()
        .naive_utc()
}

/// `archery-YYYYMMDD-HHMM.fit`, from the local start.
pub fn filename(s: &Session) -> String {
    format!("archery-{}.fit", local_start(s).format("%Y%m%d-%H%M"))
}

/// Deterministic zip of the sessions' FIT files, in start order. Names that
/// clash get "-2", "-3"… suffixes.
pub fn zip(sessions: &[Session]) -> zip::result::ZipResult<Vec<u8>> {
    let mut sorted: Vec<&Session> = sessions.iter().collect();
    sorted.sort_by_key(|s| (s.start_unix, s.created_unix, s.id));
    let mut seen: HashMap<String, u32> = HashMap::new();
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for s in sorted {
        let base = filename(s);
        let n = seen
            .entry(base.clone())
            .and_modify(|n| *n += 1)
            .or_insert(1);
        let name = if *n == 1 {
            base
        } else {
            format!("{}-{n}.fit", base.trim_end_matches(".fit"))
        };
        let t = local_start(s);
        let mtime = zip::DateTime::from_date_and_time(
            t.year().clamp(1980, 2107) as u16,
            t.month() as u8,
            t.day() as u8,
            t.hour() as u8,
            t.minute() as u8,
            t.second() as u8,
        )
        .unwrap_or_default();
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .last_modified_time(mtime);
        w.start_file(name, opts)?;
        w.write_all(&crate::fit::encode(&activity(s)))?;
    }
    Ok(w.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calc::{BowParams, BowType, compute};
    use crate::model::Session;
    use std::io::Read;

    fn session(id: u128, local: &str) -> Session {
        let params = BowParams {
            bow_type: BowType::Recurve,
            peak_lb: 40.0,
            holding_lb: 40.0,
            draw_length_in: 28.0,
            rig_kg: 0.0,
            hold_s: 15.0,
        };
        let local = chrono::NaiveDateTime::parse_from_str(local, "%Y-%m-%dT%H:%M").unwrap();
        Session {
            id,
            bow_id: 1,
            bow_name: "R".into(),
            result: compute(&params, 60),
            params,
            start_unix: local.and_utc().timestamp() - 120 * 60,
            utc_offset_min: 120,
            duration_s: 3600,
            end_size: 6,
            shots: 60,
            created_unix: 1_797_240_000,
            exported_unix: None,
            garmin: None,
        }
    }

    #[test]
    fn activity_maps_session() {
        let s = session(42, "2026-12-14T10:30");
        let a = activity(&s);
        assert_eq!(a.start_unix, s.start_unix);
        assert_eq!(a.utc_offset_min, 120);
        assert_eq!(a.duration_s, 3600);
        assert_eq!(a.kcal, s.result.kcal);
        assert_eq!(a.created_unix, s.created_unix);
        assert_eq!(a.serial, crate::fit::serial_from_id(42));
    }

    #[test]
    fn filename_uses_local_start() {
        assert_eq!(
            filename(&session(1, "2026-12-14T10:30")),
            "archery-20261214-1030.fit"
        );
    }

    #[test]
    fn zip_is_deterministic_and_suffixes_clashes() {
        let a = session(1, "2026-12-14T10:30");
        let b = session(2, "2026-12-14T10:30");
        let c = session(3, "2026-12-01T09:00");
        let z = zip(&[a.clone(), b.clone(), c.clone()]).unwrap();
        assert_eq!(z, zip(&[a.clone(), b.clone(), c.clone()]).unwrap());
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(z)).unwrap();
        let names: Vec<String> = (0..ar.len())
            .map(|i| ar.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "archery-20261201-0900.fit",
                "archery-20261214-1030.fit",
                "archery-20261214-1030-2.fit"
            ]
        );
        let mut bytes = Vec::new();
        ar.by_index(0).unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, crate::fit::encode(&activity(&c)));
    }
}
