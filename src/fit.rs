//! Minimal FIT activity encoder.
//!
//! Writes just enough messages for Garmin Connect to import a manual
//! "archery" activity carrying total calories. Output is deterministic.

/// Seconds between the Unix epoch and the FIT epoch (1989-12-31T00:00:00Z).
pub const FIT_EPOCH_UNIX: i64 = 631_065_600;

const PROFILE_VERSION: u16 = 2100;
const PROTOCOL_VERSION: u8 = 0x20;

// Base types.
const ENUM: u8 = 0x00;
const U16: u8 = 0x84;
const U32: u8 = 0x86;
const U32Z: u8 = 0x8C;

// Global message numbers.
const MSG_FILE_ID: u16 = 0;
const MSG_SESSION: u16 = 18;
const MSG_LAP: u16 = 19;
const MSG_RECORD: u16 = 20;
const MSG_EVENT: u16 = 21;
const MSG_ACTIVITY: u16 = 34;

/// FIT SDK 21.200+; Garmin Connect shows it as "Archery".
const SPORT_ARCHERY: u8 = 79;
const SUB_SPORT_GENERIC: u8 = 0;
const MANUFACTURER_DEVELOPMENT: u16 = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitActivity {
    /// UTC seconds since the Unix epoch; must be after the FIT epoch.
    pub start_unix: i64,
    /// Local offset at start, minutes (e.g. 60 or -300).
    pub utc_offset_min: i32,
    pub duration_s: u32,
    pub kcal: u16,
    /// Session creation time, UTC.
    pub created_unix: i64,
    /// Derived from the session id; must be non-zero.
    pub serial: u32,
}

/// FIT date_time values below this are system-relative, not absolute.
const FIT_MIN_ABSOLUTE: i64 = 0x1000_0000;
/// Longest accepted activity.
pub const MAX_DURATION_S: u32 = 24 * 3600;

impl FitActivity {
    /// Checks that the activity can be encoded faithfully.
    pub fn validate(&self) -> Result<(), String> {
        if self.duration_s == 0 || self.duration_s > MAX_DURATION_S {
            return Err("duration must be between 1 second and 24 hours".into());
        }
        let lo = FIT_EPOCH_UNIX + FIT_MIN_ABSOLUTE;
        let hi = FIT_EPOCH_UNIX + i64::from(u32::MAX) - 1 - i64::from(MAX_DURATION_S) - 14 * 3600;
        for t in [self.start_unix, self.created_unix] {
            if !(lo..=hi).contains(&t) {
                return Err("time is outside the FIT date range (1998-07-04 .. 2126)".into());
            }
        }
        Ok(())
    }
}

/// XOR of the id's four 32-bit words; 0 (invalid for uint32z) maps to 1.
pub fn serial_from_id(id: u128) -> u32 {
    let folded = (id as u32) ^ ((id >> 32) as u32) ^ ((id >> 64) as u32) ^ ((id >> 96) as u32);
    folded.max(1)
}

/// Running FIT CRC-16 (algorithm from the FIT SDK).
pub fn fit_crc16(mut crc: u16, bytes: &[u8]) -> u16 {
    const T: [u16; 16] = [
        0x0000, 0xCC01, 0xD801, 0x1400, 0xF001, 0x3C00, 0x2800, 0xE401, 0xA001, 0x6C00, 0x7800,
        0xB401, 0x5000, 0x9C01, 0x8801, 0x4400,
    ];
    for &b in bytes {
        let mut tmp = T[(crc & 0xF) as usize];
        crc = (crc >> 4) & 0x0FFF;
        crc ^= tmp ^ T[(b & 0xF) as usize];
        tmp = T[(crc & 0xF) as usize];
        crc = (crc >> 4) & 0x0FFF;
        crc ^= tmp ^ T[((b >> 4) & 0xF) as usize];
    }
    crc
}

/// A field value; its base type and size follow from the variant.
#[derive(Clone, Copy)]
enum F {
    Enum(u8),
    U16(u16),
    U32(u32),
    U32z(u32),
}

impl F {
    fn base_type(self) -> u8 {
        match self {
            F::Enum(_) => ENUM,
            F::U16(_) => U16,
            F::U32(_) => U32,
            F::U32z(_) => U32Z,
        }
    }
    fn write(self, out: &mut Vec<u8>) {
        match self {
            F::Enum(v) => out.push(v),
            F::U16(v) => out.extend_from_slice(&v.to_le_bytes()),
            F::U32(v) | F::U32z(v) => out.extend_from_slice(&v.to_le_bytes()),
        }
    }
    fn size(self) -> u8 {
        match self {
            F::Enum(_) => 1,
            F::U16(_) => 2,
            F::U32(_) | F::U32z(_) => 4,
        }
    }
}

struct Writer {
    data: Vec<u8>,
    defined: Vec<u16>,
}

impl Writer {
    /// Writes a data message, emitting its definition the first time this
    /// global message number is seen. Messages of one kind must always carry
    /// the same field list.
    fn message(&mut self, global: u16, fields: &[(u8, F)]) {
        let local = match self.defined.iter().position(|&g| g == global) {
            Some(i) => i as u8,
            None => {
                let local = self.defined.len() as u8;
                self.defined.push(global);
                self.data.extend_from_slice(&[0x40 | local, 0, 0]);
                self.data.extend_from_slice(&global.to_le_bytes());
                self.data.push(fields.len() as u8);
                for &(num, v) in fields {
                    self.data.extend_from_slice(&[num, v.size(), v.base_type()]);
                }
                local
            }
        };
        self.data.push(local);
        for &(_, v) in fields {
            v.write(&mut self.data);
        }
    }
}

fn fit_time(unix: i64) -> u32 {
    (unix - FIT_EPOCH_UNIX) as u32
}

pub fn encode(a: &FitActivity) -> Vec<u8> {
    let t0 = fit_time(a.start_unix);
    let t1 = t0 + a.duration_s;
    let ms = a.duration_s.saturating_mul(1000);
    let local_t1 = (i64::from(t1) + i64::from(a.utc_offset_min) * 60) as u32;

    let mut w = Writer {
        data: Vec::new(),
        defined: Vec::new(),
    };
    w.message(
        MSG_FILE_ID,
        &[
            (0, F::Enum(4)), // activity
            (1, F::U16(MANUFACTURER_DEVELOPMENT)),
            (2, F::U16(1)),
            (3, F::U32z(a.serial)),
            (4, F::U32(fit_time(a.created_unix))),
        ],
    );
    // event: timer start
    w.message(
        MSG_EVENT,
        &[(253, F::U32(t0)), (0, F::Enum(0)), (1, F::Enum(0))],
    );
    w.message(MSG_RECORD, &[(253, F::U32(t0))]);
    w.message(MSG_RECORD, &[(253, F::U32(t1))]);
    // event: timer stop_all
    w.message(
        MSG_EVENT,
        &[(253, F::U32(t1)), (0, F::Enum(0)), (1, F::Enum(4))],
    );
    w.message(
        MSG_LAP,
        &[
            (253, F::U32(t1)),
            (0, F::Enum(9)), // lap
            (1, F::Enum(1)), // stop
            (2, F::U32(t0)),
            (7, F::U32(ms)),
            (8, F::U32(ms)),
            (11, F::U16(a.kcal)),
            (25, F::Enum(SPORT_ARCHERY)),
            (39, F::Enum(SUB_SPORT_GENERIC)),
        ],
    );
    w.message(
        MSG_SESSION,
        &[
            (253, F::U32(t1)),
            (0, F::Enum(8)), // session
            (1, F::Enum(1)), // stop
            (2, F::U32(t0)),
            (5, F::Enum(SPORT_ARCHERY)),
            (6, F::Enum(SUB_SPORT_GENERIC)),
            (7, F::U32(ms)),
            (8, F::U32(ms)),
            (11, F::U16(a.kcal)),
            (25, F::U16(0)), // first_lap_index
            (26, F::U16(1)), // num_laps
        ],
    );
    w.message(
        MSG_ACTIVITY,
        &[
            (253, F::U32(t1)),
            (0, F::U32(ms)),
            (1, F::U16(1)),   // num_sessions
            (2, F::Enum(0)),  // manual
            (3, F::Enum(26)), // activity
            (4, F::Enum(1)),  // stop
            (5, F::U32(local_t1)),
        ],
    );

    let mut out = Vec::with_capacity(14 + w.data.len() + 2);
    out.push(14);
    out.push(PROTOCOL_VERSION);
    out.extend_from_slice(&PROFILE_VERSION.to_le_bytes());
    out.extend_from_slice(&(w.data.len() as u32).to_le_bytes());
    out.extend_from_slice(b".FIT");
    let hcrc = fit_crc16(0, &out);
    out.extend_from_slice(&hcrc.to_le_bytes());
    out.extend_from_slice(&w.data);
    let crc = fit_crc16(0, &out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fitparser::profile::MesgNum;
    use fitparser::{FitDataRecord, Value};

    const T0: i64 = 1_765_704_600; // 2025-12-14 09:30Z

    fn sample() -> FitActivity {
        FitActivity {
            start_unix: T0,
            utc_offset_min: 60,
            duration_s: 7200,
            kcal: 21,
            created_unix: 1_765_712_000,
            serial: 42,
        }
    }

    fn field(recs: &[FitDataRecord], kind: MesgNum, name: &str) -> Value {
        recs.iter()
            .find(|r| r.kind() == kind)
            .unwrap_or_else(|| panic!("no {kind:?} message"))
            .fields()
            .iter()
            .find(|f| f.name() == name)
            .unwrap_or_else(|| panic!("no {name} in {kind:?}"))
            .value()
            .clone()
    }

    fn unix_of(v: &Value) -> i64 {
        match v {
            Value::Timestamp(t) => t.timestamp(),
            other => panic!("not a timestamp: {other:?}"),
        }
    }

    /// fitparser decodes `local_timestamp` (FIT local_date_time) as seconds
    /// since 1989-12-31 in the *machine's* zone; mirror that so the check is
    /// about the raw field value and independent of the test machine's TZ.
    fn as_decoded_local(local_unix: i64) -> Value {
        use chrono::{Duration, Local, NaiveDate, TimeZone};
        let epoch = NaiveDate::from_ymd_opt(1989, 12, 31)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let base = Local.from_local_datetime(&epoch).unwrap();
        Value::Timestamp(base + Duration::seconds(local_unix - FIT_EPOCH_UNIX))
    }

    #[test]
    fn validate_accepts_sample() {
        assert_eq!(sample().validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_zero_and_overlong_duration() {
        let mut a = sample();
        a.duration_s = 0;
        assert!(a.validate().is_err());
        a.duration_s = 86_401;
        assert!(a.validate().is_err());
    }

    #[test]
    fn validate_rejects_dates_fit_cannot_represent() {
        for start in [
            0,
            FIT_EPOCH_UNIX + 1,
            883_612_800,   /* 1998-01-01 */
            7_258_118_400, /* 2200-01-01 */
        ] {
            let mut a = sample();
            a.start_unix = start;
            assert!(a.validate().is_err(), "{start}");
        }
    }

    #[test]
    fn crc_of_empty_is_zero() {
        assert_eq!(fit_crc16(0, &[]), 0);
    }

    #[test]
    fn file_crc_checks_out() {
        let b = encode(&sample());
        assert_eq!(fit_crc16(0, &b), 0);
    }

    #[test]
    fn decodes_with_fitparser() {
        let b = encode(&sample());
        let recs = fitparser::from_bytes(&b).expect("valid FIT");
        assert_eq!(
            field(&recs, MesgNum::Session, "total_calories"),
            Value::UInt16(21)
        );
        assert_eq!(
            field(&recs, MesgNum::Session, "sport"),
            Value::String("archery".into())
        );
        assert_eq!(
            field(&recs, MesgNum::Session, "total_elapsed_time"),
            Value::Float64(7200.0)
        );
        assert_eq!(unix_of(&field(&recs, MesgNum::Session, "start_time")), T0);
        assert_eq!(
            field(&recs, MesgNum::Activity, "num_sessions"),
            Value::UInt16(1)
        );
        assert_eq!(
            field(&recs, MesgNum::FileId, "serial_number"),
            Value::UInt32z(42)
        );
        assert_eq!(
            field(&recs, MesgNum::FileId, "type"),
            Value::String("activity".into())
        );
    }

    #[test]
    fn local_timestamp_positive_offset() {
        let recs = fitparser::from_bytes(&encode(&sample())).unwrap();
        let v = field(&recs, MesgNum::Activity, "local_timestamp");
        assert_eq!(v, as_decoded_local(T0 + 7200 + 3600));
    }

    #[test]
    fn negative_offset_local_timestamp() {
        let mut a = sample();
        a.utc_offset_min = -300;
        let recs = fitparser::from_bytes(&encode(&a)).unwrap();
        let v = field(&recs, MesgNum::Activity, "local_timestamp");
        assert_eq!(v, as_decoded_local(T0 + 7200 - 18000));
    }

    #[test]
    fn deterministic_bytes() {
        assert_eq!(encode(&sample()), encode(&sample()));
    }

    #[test]
    fn different_serial_different_bytes() {
        let mut a = sample();
        a.serial = 43;
        assert_ne!(encode(&a), encode(&sample()));
    }

    #[test]
    fn serial_uses_all_bits() {
        assert_ne!(serial_from_id(1), serial_from_id(1 | (2u128 << 64)));
        assert_ne!(serial_from_id(5), serial_from_id(5 | (9u128 << 96)));
        assert_eq!(serial_from_id(0), 1);
        // 1 ^ 1 = 0, which maps to 1.
        assert_eq!(serial_from_id(1 | (1u128 << 32)), 1);
    }

    #[test]
    fn serial_never_zero() {
        assert_eq!(serial_from_id(1u128 << 64), 1);
        assert_eq!(serial_from_id(7), 7);
    }
}
