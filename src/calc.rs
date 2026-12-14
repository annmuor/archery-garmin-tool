//! Bow-work calorie and load model. All internals in SI units.

use serde::{Deserialize, Serialize};

pub const LB_TO_N: f64 = 4.448_221_615;
pub const INCH_TO_M: f64 = 0.0254;

/// Shape of the draw-force curve (area under it relative to peak × stroke).
const K_RECURVE: f64 = 0.5;
const K_COMPOUND: f64 = 0.75;
/// Muscle efficiency for the dynamic draw.
const MUSCLE_EFFICIENCY: f64 = 0.25;
/// Isometric holding cost, W per newton held (rough estimate).
const ISOMETRIC_W_PER_N: f64 = 0.15;
/// Lever factor: the rig is held at arm's length.
const RIG_LEVER_FACTOR: f64 = 2.0;
const G: f64 = 9.81;
const BRACE_RECURVE_IN: f64 = 8.5;
const BRACE_COMPOUND_IN: f64 = 7.0;
pub const J_PER_KCAL: f64 = 4184.0;
/// 0xFFFF means "invalid" in FIT's uint16.
const MAX_KCAL: f64 = 65_534.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BowType {
    Recurve,
    Compound,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BowParams {
    pub bow_type: BowType,
    pub peak_lb: f64,
    /// Ignored for recurve (holding weight = peak).
    pub holding_lb: f64,
    pub draw_length_in: f64,
    pub rig_kg: f64,
    pub hold_s: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionResult {
    pub kcal_exact: f64,
    /// `kcal_exact` rounded, capped at 65 534 (0xFFFF is FIT's "invalid").
    pub kcal: u16,
    pub total_drawn_lb: f64,
    /// Time at holding weight; also the time the rig is held.
    pub hold_seconds: f64,
    /// Effective holding weight used (peak for recurve).
    pub holding_lb: f64,
    pub rig_kg: f64,
}

impl BowParams {
    /// Rejects values the model cannot use: non-finite, negative, zero peak
    /// or draw length, and a compound holding weight above peak.
    pub fn validate(&self) -> Result<(), String> {
        let fields = [
            ("peak weight", self.peak_lb),
            ("holding weight", self.holding_lb),
            ("draw length", self.draw_length_in),
            ("rig weight", self.rig_kg),
            ("hold time", self.hold_s),
        ];
        for (name, v) in fields {
            if !v.is_finite() || v < 0.0 {
                return Err(format!("{name} must be a non-negative number"));
            }
        }
        if self.peak_lb == 0.0 {
            return Err("peak weight must be above 0".into());
        }
        if self.draw_length_in == 0.0 {
            return Err("draw length must be above 0".into());
        }
        if self.bow_type == BowType::Compound && self.holding_lb > self.peak_lb {
            return Err("holding weight cannot exceed peak weight".into());
        }
        Ok(())
    }

    fn effective_holding_lb(&self) -> f64 {
        match self.bow_type {
            BowType::Recurve => self.peak_lb,
            BowType::Compound => self.holding_lb,
        }
    }
}

/// Metabolic energy of one shot (draw + hold), in joules.
pub fn per_shot_joules(p: &BowParams) -> f64 {
    let (k, brace_in) = match p.bow_type {
        BowType::Recurve => (K_RECURVE, BRACE_RECURVE_IN),
        BowType::Compound => (K_COMPOUND, BRACE_COMPOUND_IN),
    };
    let stroke_m = ((p.draw_length_in - brace_in) * INCH_TO_M).max(0.0);
    let e_draw = k * p.peak_lb * LB_TO_N * stroke_m / MUSCLE_EFFICIENCY;
    let held_n = p.effective_holding_lb() * LB_TO_N + RIG_LEVER_FACTOR * p.rig_kg * G;
    let e_hold = ISOMETRIC_W_PER_N * held_n * p.hold_s;
    e_draw + e_hold
}

pub fn compute(p: &BowParams, shots: u32) -> SessionResult {
    let n = f64::from(shots);
    let kcal_exact = n * per_shot_joules(p) / J_PER_KCAL;
    SessionResult {
        kcal_exact,
        kcal: kcal_exact.round().min(MAX_KCAL) as u16,
        total_drawn_lb: n * p.peak_lb,
        hold_seconds: n * p.hold_s,
        holding_lb: p.effective_holding_lb(),
        rig_kg: p.rig_kg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recurve40() -> BowParams {
        BowParams {
            bow_type: BowType::Recurve,
            peak_lb: 40.0,
            holding_lb: 40.0,
            draw_length_in: 28.0,
            rig_kg: 0.0,
            hold_s: 15.0,
        }
    }
    fn compound60() -> BowParams {
        BowParams {
            bow_type: BowType::Compound,
            peak_lb: 60.0,
            holding_lb: 12.0,
            draw_length_in: 28.0,
            rig_kg: 4.0,
            hold_s: 15.0,
        }
    }

    #[test]
    fn recurve_anchor() {
        let j = per_shot_joules(&recurve40());
        assert!((j / 4184.0 - 0.1378).abs() < 0.001, "got {}", j / 4184.0);
    }

    #[test]
    fn compound_anchor() {
        let r = compute(&compound60(), 120);
        assert!(
            (r.kcal_exact / 120.0 - 0.1730).abs() < 0.001,
            "got {}",
            r.kcal_exact / 120.0
        );
        assert_eq!(r.kcal, 21);
    }

    #[test]
    fn recurve_with_rig_anchor() {
        let mut p = recurve40();
        p.rig_kg = 2.5;
        assert!((per_shot_joules(&p) / 4184.0 - 0.1642).abs() < 0.001);
    }

    #[test]
    fn recurve_ignores_holding_weight() {
        let mut p = recurve40();
        p.holding_lb = 10.0;
        assert_eq!(per_shot_joules(&p), per_shot_joules(&recurve40()));
        assert_eq!(compute(&p, 1).holding_lb, 40.0);
    }

    #[test]
    fn short_draw_clamps_to_zero_draw_energy() {
        let mut p = recurve40();
        p.draw_length_in = 8.0;
        p.hold_s = 0.0;
        assert_eq!(per_shot_joules(&p), 0.0);
    }

    #[test]
    fn load_figures() {
        let r = compute(&recurve40(), 120);
        assert_eq!(r.total_drawn_lb, 4800.0);
        assert_eq!(r.hold_seconds, 1800.0);
    }

    #[test]
    fn validate_accepts_sane_bows() {
        assert_eq!(recurve40().validate(), Ok(()));
        assert_eq!(compound60().validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_negative_and_nan() {
        for f in [
            |p: &mut BowParams| p.peak_lb = -40.0,
            |p: &mut BowParams| p.peak_lb = f64::NAN,
            |p: &mut BowParams| p.peak_lb = 0.0,
            |p: &mut BowParams| p.holding_lb = -1.0,
            |p: &mut BowParams| p.rig_kg = -1.0,
            |p: &mut BowParams| p.hold_s = f64::INFINITY,
            |p: &mut BowParams| p.draw_length_in = 0.0,
        ] {
            let mut p = compound60();
            f(&mut p);
            assert!(p.validate().is_err(), "{p:?}");
        }
    }

    #[test]
    fn validate_rejects_compound_holding_above_peak() {
        let mut p = compound60();
        p.holding_lb = 70.0;
        assert!(p.validate().is_err());
    }

    #[test]
    fn kcal_never_hits_invalid_sentinel() {
        assert_eq!(compute(&compound60(), 1_000_000).kcal, 65_534);
    }

    #[test]
    fn zero_shots_is_zero() {
        assert_eq!(compute(&recurve40(), 0).kcal, 0);
    }
}
