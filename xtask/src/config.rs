//! Reader for `xtask/coverage.toml`.
//!
//! Hand-rolled parser for the exact documented subset of TOML the gate
//! consumes (`[floors]`, `[crates]`, `[waivers.<crate>]`) — strict and
//! fail-closed: unknown keys, malformed values, and duplicate keys are
//! errors, not warnings. Strings are plain (no escapes) so a trailing `#`
//! comment can be told apart from a `#` inside a value.

use std::collections::BTreeMap;

use crate::cov::parse_iso_date;

/// Tier floors from the `[floors]` table.
#[derive(Debug, Clone, Copy)]
pub struct Floors {
    pub tier1: f64,
    pub tier2: f64,
    pub tier3: f64,
}

impl Floors {
    /// The floor for `tier`.
    #[must_use]
    pub fn for_tier(&self, tier: Tier) -> f64 {
        match tier {
            Tier::Tier1 => self.tier1,
            Tier::Tier2 => self.tier2,
            Tier::Tier3 => self.tier3,
        }
    }
}

/// Coverage tier of a crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Tier1,
    Tier2,
    Tier3,
}

impl Tier {
    /// Parse a tier name as written in `[crates]`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "tier1" => Ok(Self::Tier1),
            "tier2" => Ok(Self::Tier2),
            "tier3" => Ok(Self::Tier3),
            other => Err(format!(
                "unknown tier '{other}' (expected tier1, tier2, or tier3)"
            )),
        }
    }

    /// The tier name as written in the config.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tier1 => "tier1",
            Self::Tier2 => "tier2",
            Self::Tier3 => "tier3",
        }
    }
}

/// A temporary, reviewed waiver from a crate's permanent floor.
#[derive(Debug, Clone)]
pub struct Waiver {
    pub floor: f64,
    /// Inclusive expiry date (year, month, day). The waiver still applies ON
    /// this date; it is expired the day after.
    pub expires: (i64, u32, u32),
    pub reason: String,
}

/// Parsed coverage.toml.
#[derive(Debug, Clone)]
pub struct Config {
    pub floors: Floors,
    /// Crate -> tier. A crate not listed here is measured but not gated.
    pub crates: BTreeMap<String, Tier>,
    /// Crate -> waiver.
    pub waivers: BTreeMap<String, Waiver>,
}

impl Config {
    /// Parse the config, failing closed on anything unexpected.
    ///
    /// # Errors
    ///
    /// Returns a message with the offending line for malformed input:
    /// missing or invalid `[floors]`, unknown sections or keys, non-numeric
    /// floors, unknown tier names, or waivers missing any of
    /// floor/expires/reason (or with an empty reason / unparseable date).
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut st = ParseState::default();
        for (idx, raw) in text.lines().enumerate() {
            let lineno = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(header) = line.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                st.enter_section(header, lineno)?;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!(
                    "coverage.toml:{lineno}: expected `key = value`, got: {line}"
                ));
            };
            let parsed = parse_value(value).map_err(|e| format!("coverage.toml:{lineno}: {e}"))?;
            st.set_key(key.trim(), parsed, lineno)?;
        }
        st.finish(text.lines().count())
    }
}

/// Mutable parse state; one instance per [`Config::parse`] call.
#[derive(Default)]
struct ParseState {
    floor_vals: [Option<f64>; 3],
    in_floors: bool,
    crates: BTreeMap<String, Tier>,
    waivers: BTreeMap<String, Waiver>,
    waiver_crate: Option<String>,
    waiver_floor: Option<f64>,
    waiver_expires: Option<(i64, u32, u32)>,
    waiver_reason: Option<String>,
}

impl ParseState {
    /// Switch sections; closes out any pending waiver first.
    fn enter_section(&mut self, header: &str, lineno: usize) -> Result<(), String> {
        self.close_waiver(lineno)?;
        self.in_floors = false;
        if header == "floors" {
            self.in_floors = true;
        } else if let Some(name) = header.strip_prefix("waivers.") {
            if name.is_empty() {
                return Err(format!(
                    "coverage.toml:{lineno}: empty crate name in [{header}]"
                ));
            }
            self.waiver_crate = Some(name.to_string());
        } else if header != "crates" {
            return Err(format!(
                "coverage.toml:{lineno}: unknown section [{header}]"
            ));
        }
        Ok(())
    }

    /// Dispatch a `key = value` line to the active section's handler.
    fn set_key(&mut self, key: &str, value: Value, lineno: usize) -> Result<(), String> {
        if self.in_floors {
            self.set_floor(key, &value, lineno)
        } else if self.waiver_crate.is_some() {
            self.set_waiver_field(key, value, lineno)
        } else {
            self.set_crate_tier(key, value, lineno)
        }
    }

    fn set_floor(&mut self, key: &str, value: &Value, lineno: usize) -> Result<(), String> {
        let slot = match key {
            "tier1" => 0,
            "tier2" => 1,
            "tier3" => 2,
            other => {
                return Err(format!(
                    "coverage.toml:{lineno}: unknown key '{other}' in [floors]"
                ));
            }
        };
        let Value::Num(n) = *value else {
            return Err(format!(
                "coverage.toml:{lineno}: [floors].{key} must be a number"
            ));
        };
        if !(0.0..=100.0).contains(&n) {
            return Err(format!(
                "coverage.toml:{lineno}: [floors].{key} must be within 0..=100, got {n}"
            ));
        }
        if self.floor_vals[slot].is_some() {
            return Err(format!(
                "coverage.toml:{lineno}: duplicate key '{key}' in [floors]"
            ));
        }
        self.floor_vals[slot] = Some(n);
        Ok(())
    }

    fn set_waiver_field(&mut self, key: &str, value: Value, lineno: usize) -> Result<(), String> {
        match (key, value) {
            ("floor", Value::Num(n)) => {
                if !(0.0..=100.0).contains(&n) {
                    return Err(format!(
                        "coverage.toml:{lineno}: waiver floor must be within 0..=100, got {n}"
                    ));
                }
                self.waiver_floor = Some(n);
            }
            ("floor", _) => {
                return Err(format!(
                    "coverage.toml:{lineno}: waiver floor must be a number"
                ));
            }
            ("expires", Value::Str(s)) => {
                self.waiver_expires = Some(
                    parse_iso_date(&s)
                        .map_err(|e| format!("coverage.toml:{lineno}: expires: {e}"))?,
                );
            }
            ("expires", _) => {
                return Err(format!(
                    "coverage.toml:{lineno}: waiver expires must be a \"YYYY-MM-DD\" string"
                ));
            }
            ("reason", Value::Str(s)) => {
                if s.trim().is_empty() {
                    return Err(format!(
                        "coverage.toml:{lineno}: waiver reason must not be empty"
                    ));
                }
                self.waiver_reason = Some(s);
            }
            ("reason", _) => {
                return Err(format!(
                    "coverage.toml:{lineno}: waiver reason must be a string"
                ));
            }
            (other, _) => {
                return Err(format!(
                    "coverage.toml:{lineno}: unknown key '{other}' in waiver section"
                ));
            }
        }
        Ok(())
    }

    fn set_crate_tier(&mut self, key: &str, value: Value, lineno: usize) -> Result<(), String> {
        // Tier names may be bare or quoted.
        let tier_name = match value {
            Value::Word(w) => w,
            Value::Str(s) => s,
            Value::Num(_) => {
                return Err(format!(
                    "coverage.toml:{lineno}: [crates].{key} must be a tier name (tier1/tier2/tier3)"
                ));
            }
        };
        let tier = Tier::parse(&tier_name).map_err(|e| format!("coverage.toml:{lineno}: {e}"))?;
        if self.crates.contains_key(key) {
            return Err(format!(
                "coverage.toml:{lineno}: duplicate crate '{key}' in [crates]"
            ));
        }
        self.crates.insert(key.to_string(), tier);
        Ok(())
    }

    /// Materialize a completed `[waivers.<crate>]` section.
    fn close_waiver(&mut self, lineno: usize) -> Result<(), String> {
        let Some(name) = self.waiver_crate.take() else {
            return Ok(());
        };
        let (Some(floor), Some(expires), Some(reason)) = (
            self.waiver_floor.take(),
            self.waiver_expires.take(),
            self.waiver_reason.take(),
        ) else {
            return Err(format!(
                "coverage.toml:{lineno}: waiver for '{name}' is missing floor, expires, or reason"
            ));
        };
        self.waivers.insert(
            name,
            Waiver {
                floor,
                expires,
                reason,
            },
        );
        Ok(())
    }

    /// Validate cross-section invariants and build the [`Config`].
    fn finish(mut self, last_line: usize) -> Result<Config, String> {
        self.close_waiver(last_line)?;
        let missing = ["tier1", "tier2", "tier3"]
            .iter()
            .enumerate()
            .filter(|(i, _)| self.floor_vals[*i].is_none())
            .map(|(_, k)| *k)
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(format!(
                "coverage.toml: [floors] is missing: {}",
                missing.join(", ")
            ));
        }
        let [Some(tier1), Some(tier2), Some(tier3)] = self.floor_vals else {
            unreachable!("missing floors validated above")
        };
        if self.crates.is_empty() {
            return Err(
                "coverage.toml: [crates] lists no crates — the gate would be vacuous".to_string(),
            );
        }
        Ok(Config {
            floors: Floors {
                tier1,
                tier2,
                tier3,
            },
            crates: self.crates,
            waivers: self.waivers,
        })
    }
}

enum Value {
    Str(String),
    Num(f64),
    Word(String),
}

/// Parse a right-hand value: `"string"`, number, or bare word, with an
/// optional trailing `#` comment (outside quotes).
fn parse_value(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let Some(close) = rest.find('"') else {
            return Err("unterminated string (plain strings, no escapes)".to_string());
        };
        let inner = &rest[..close];
        let after = rest[close + 1..].trim();
        if !after.is_empty() && !after.starts_with('#') {
            return Err(format!("unexpected text after string: {after}"));
        }
        return Ok(Value::Str(inner.to_string()));
    }
    // Bare value: comment starts at the first '#'.
    let bare = trimmed.split('#').next().unwrap_or("").trim();
    if bare.is_empty() {
        return Err("empty value".to_string());
    }
    if let Ok(n) = bare.parse::<f64>() {
        return Ok(Value::Num(n));
    }
    if bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Ok(Value::Word(bare.to_string()));
    }
    Err(format!("cannot parse value: {bare}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
# leading comment
[floors]
tier1 = 90.0
tier2 = 80.0
tier3 = 0.0

[crates]
app = "tier1"
xtask = "tier3"

[waivers.app]
floor = 85.0
expires = "2027-01-14"
reason = "hash # inside a reason stays intact"
"#;

    #[test]
    fn parses_full_config() {
        let cfg = Config::parse(FULL).expect("valid config");
        assert_eq!(cfg.floors.tier1, 90.0);
        assert_eq!(cfg.floors.tier3, 0.0);
        assert_eq!(cfg.crates.get("app"), Some(&Tier::Tier1));
        assert_eq!(cfg.crates.get("xtask"), Some(&Tier::Tier3));
        let w = cfg.waivers.get("app").expect("waiver present");
        assert_eq!(w.floor, 85.0);
        assert_eq!(w.expires, (2027, 1, 14));
        assert!(w.reason.contains("stays intact"));
        assert!(
            w.reason.contains('#'),
            "inline '#' must survive inside strings"
        );
    }

    #[test]
    fn missing_floors_key_fails() {
        let err = Config::parse("[floors]\ntier1 = 90.0\n\n[crates]\napp = \"tier1\"\n")
            .expect_err("missing tier2/tier3 must fail");
        assert!(err.contains("missing: tier2, tier3"), "{err}");
    }

    #[test]
    fn unknown_section_fails() {
        let err = Config::parse("[floors]\ntier1 = 1.0\ntier2 = 1.0\ntier3 = 0.0\n[nope]\n")
            .expect_err("unknown section");
        assert!(err.contains("unknown section [nope]"), "{err}");
    }

    #[test]
    fn unknown_waiver_key_fails() {
        let text = "[floors]\ntier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0\n[crates]\napp = \"tier1\"\n[waivers.app]\nfloor = 85.0\nexpires = \"2027-01-14\"\nreason = \"x\"\nnote = \"y\"\n";
        let err = Config::parse(text).expect_err("unknown waiver key");
        assert!(err.contains("unknown key 'note'"), "{err}");
    }

    #[test]
    fn incomplete_waiver_fails() {
        let text = "[floors]\ntier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0\n[crates]\napp = \"tier1\"\n[waivers.app]\nfloor = 85.0\nexpires = \"2027-01-14\"\n";
        let err = Config::parse(text).expect_err("waiver without reason");
        assert!(err.contains("missing floor, expires, or reason"), "{err}");
    }

    #[test]
    fn empty_crates_section_fails() {
        let err = Config::parse("[floors]\ntier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0\n[crates]\n")
            .expect_err("vacuous gate");
        assert!(err.contains("lists no crates"), "{err}");
    }

    #[test]
    fn floor_out_of_range_fails() {
        let err = Config::parse(
            "[floors]\ntier1 = 190.0\ntier2 = 80.0\ntier3 = 0.0\n[crates]\napp = \"tier1\"\n",
        )
        .expect_err("floor > 100");
        assert!(err.contains("0..=100"), "{err}");
    }

    #[test]
    fn bad_date_fails() {
        let text = "[floors]\ntier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0\n[crates]\napp = \"tier1\"\n[waivers.app]\nfloor = 85.0\nexpires = \"2027-13-40\"\nreason = \"x\"\n";
        let err = Config::parse(text).expect_err("invalid month/day");
        assert!(err.contains("expires"), "{err}");
    }

    #[test]
    fn trailing_comments_are_stripped() {
        let cfg = Config::parse(
            "[floors]\ntier1 = 90.0 # ratcheted\ntier2 = 80.0\ntier3 = 0.0\n[crates]\napp = \"tier1\"\n",
        )
        .expect("valid config");
        assert_eq!(cfg.floors.tier1, 90.0);
    }
}
