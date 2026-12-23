//! Stored records.

use serde::{Deserialize, Serialize};

use crate::calc::{BowParams, SessionResult};

pub type Id = u128;

/// Random 128-bit id, never 0.
pub fn new_id() -> Id {
    loop {
        let id: u128 = rand::random();
        if id != 0 {
            return id;
        }
    }
}

/// 32 lowercase hex chars.
pub fn id_hex(id: Id) -> String {
    format!("{id:032x}")
}

pub fn parse_id(s: &str) -> Option<Id> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Bow {
    pub id: Id,
    pub name: String,
    pub params: BowParams,
    pub last_end_size: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Session {
    pub id: Id,
    pub bow_id: Id,
    /// Snapshot: name and parameters of the bow when the session was logged.
    pub bow_name: String,
    pub params: BowParams,
    pub start_unix: i64,
    pub utc_offset_min: i32,
    pub duration_s: u32,
    pub end_size: u32,
    pub shots: u32,
    pub result: SessionResult,
    pub created_unix: i64,
    pub exported_unix: Option<i64>,
    #[serde(default)]
    pub garmin: Option<GarminStatus>,
}

/// Outcome of the Garmin auto-upload for one session.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GarminStatus {
    Sending {
        since_unix: i64,
    },
    Sent {
        at_unix: i64,
        activity_id: Option<String>,
    },
    NotSent {
        reason: NotSentReason,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum NotSentReason {
    NoUnlock,
    PasskeyNotLinked,
    GaveUp,
    NeedsReconnect,
    Interrupted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_hex_roundtrip() {
        let id = new_id();
        assert_ne!(id, 0);
        let h = id_hex(id);
        assert_eq!(h.len(), 32);
        assert_eq!(h, h.to_lowercase());
        assert_eq!(parse_id(&h), Some(id));
        assert_eq!(id_hex(1), "00000000000000000000000000000001");
        assert_eq!(parse_id("zz"), None);
        assert_eq!(parse_id(&h[..31]), None);
        assert_eq!(parse_id(&format!("+{}", &h[1..])), None);
    }
}
