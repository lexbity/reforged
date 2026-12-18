//! lcov parsing and floor evaluation for the coverage gate.
//!
//! This is the module the gate trusts: `cargo llvm-cov --lcov` writes the
//! tracefile, this module reads it, and `evaluate` decides pass/fail against
//! `xtask/coverage.toml`. The checker's own logic is unit-tested here — a
//! gate that cannot be demonstrated red is not a gate.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{Config, Tier};

/// Per-file line-coverage aggregate from an lcov tracefile.
#[derive(Debug, Clone)]
pub struct FileCov {
    pub path: String,
    pub hit: u64,
    pub total: u64,
}

/// What the gate decided about one crate.
#[derive(Debug, Clone)]
pub enum Outcome {
    Pass,
    /// Below the permanent floor but a valid waiver covers it.
    Waived {
        expires: String,
        reason: String,
    },
    /// Gate failure — either below floor without (valid) waiver, or a
    /// malformed waiver. `detail` names the floor explicitly.
    Fail {
        detail: String,
    },
    /// Listed but has zero executable lines: floor dormant.
    Inactive,
    /// Tier with a non-gating floor (0.0): measured and reported only.
    Reported,
}

/// Verdict for one listed crate.
#[derive(Debug, Clone)]
pub struct CrateVerdict {
    pub name: String,
    pub tier: Tier,
    pub hit: u64,
    pub total: u64,
    pub pct: Option<f64>,
    pub floor: f64,
    pub outcome: Outcome,
}

/// Full evaluation result.
#[derive(Debug)]
pub struct Report {
    pub verdicts: Vec<CrateVerdict>,
    /// Source of crates not listed in `[crates]`: measured, informational
    /// only.
    pub unlisted: BTreeMap<String, (u64, u64)>,
}

impl Report {
    /// Number of hard gate failures.
    #[must_use]
    pub fn failures(&self) -> usize {
        self.verdicts
            .iter()
            .filter(|v| matches!(v.outcome, Outcome::Fail { .. }))
            .count()
    }

    /// Human-readable table + failure lines, as printed by `cov-check`.
    #[must_use]
    pub fn render(&self) -> String {
        // Writes to a `String` never fail, so results are explicitly
        // discarded.
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "crate     tier    lines   hit    pct     floor   verdict"
        );
        let _ = writeln!(
            out,
            "--------  ------  ------  -----  ------  ------  -----------------------"
        );
        for v in &self.verdicts {
            let pct = v
                .pct
                .map_or_else(|| "N/A".to_string(), |p| format!("{p:.1}%"));
            let floor = format!("{:.1}%", v.floor);
            let verdict = match &v.outcome {
                Outcome::Pass => "PASS".to_string(),
                Outcome::Waived { expires, .. } => format!("WAIVED (expires {expires})"),
                Outcome::Fail { .. } => "FAIL".to_string(),
                Outcome::Inactive => "inactive (no executable lines)".to_string(),
                Outcome::Reported => "reported, not gating".to_string(),
            };
            let _ = writeln!(
                out,
                "{:<8}  {:<6}  {:>6}  {:>5}  {:>6}  {:>6}  {}",
                v.name,
                v.tier.as_str(),
                v.total,
                v.hit,
                pct,
                floor,
                verdict
            );
        }
        for (name, (hit, total)) in &self.unlisted {
            let _ = writeln!(
                out,
                "{name:<8}  —       {total:>6}  {hit:>5}  —       —       unlisted (no floor)"
            );
        }
        for v in &self.verdicts {
            if let Outcome::Fail { detail } = &v.outcome {
                let _ = writeln!(out, "FAIL: {} {detail}", v.name);
            }
            if let (Outcome::Waived { expires, reason }, Some(pct)) = (&v.outcome, v.pct) {
                let _ = writeln!(
                    out,
                    "WAIVED: {} {pct:.1}% is below the {} floor {:.1}% but waiver applies \
                     (expires {expires}): {reason}",
                    v.name,
                    v.tier.as_str(),
                    v.floor
                );
            }
        }
        if self.failures() == 0 {
            let _ = writeln!(out, "coverage gate PASSED");
        } else {
            let _ = writeln!(
                out,
                "coverage gate FAILED ({} crate(s) below floor)",
                self.failures()
            );
        }
        out
    }
}

/// Parse an lcov tracefile (`SF`/`DA`/`end_of_record` records). Other record
/// kinds (FN, BRDA, summaries) are ignored — the gate is line coverage.
///
/// # Errors
///
/// Returns a message with the offending line number for a `DA` outside an
/// `SF` record, an `end_of_record` without a record, a record missing its
/// `end_of_record` at EOF, or a malformed `DA` count.
pub fn parse_lcov(text: &str) -> Result<Vec<FileCov>, String> {
    let mut out = Vec::new();
    let mut cur: Option<FileCov> = None;
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(path) = line.strip_prefix("SF:") {
            if cur.is_some() {
                return Err(format!(
                    "lcov line {lineno}: SF record without end_of_record"
                ));
            }
            cur = Some(FileCov {
                path: path.trim().to_string(),
                hit: 0,
                total: 0,
            });
        } else if let Some(rest) = line.strip_prefix("DA:") {
            let fc = cur
                .as_mut()
                .ok_or_else(|| format!("lcov line {lineno}: DA outside an SF record"))?;
            let count_str = rest
                .split(',')
                .nth(1)
                .ok_or_else(|| format!("lcov line {lineno}: DA needs line,count, got: {rest}"))?;
            let count: u64 = count_str
                .trim()
                .parse()
                .map_err(|e| format!("lcov line {lineno}: bad DA count '{count_str}': {e}"))?;
            fc.total += 1;
            if count > 0 {
                fc.hit += 1;
            }
        } else if line == "end_of_record" {
            if let Some(fc) = cur.take() {
                out.push(fc);
            } else {
                return Err(format!("lcov line {lineno}: end_of_record without SF"));
            }
        }
        // Everything else (FN, FNDA, BRDA, BRH, summaries): ignored.
    }
    if cur.is_some() {
        return Err("lcov: truncated record — missing end_of_record at end of file".to_string());
    }
    Ok(out)
}

/// Rewrite absolute source paths under the workspace root to
/// workspace-relative form, so [`crate_of`] can attribute them. Paths
/// outside the root are left unchanged (they surface as unlisted and are
/// reported, never gated).
///
/// `cargo llvm-cov --lcov` emits absolute `SF:` paths; without this
/// normalization the root crate's lines land under the checkout directory's
/// basename and the floor passes vacuously — the exact failure this gate
/// exists to prevent.
pub fn normalize_paths(files: &mut [FileCov], root: &std::path::Path) {
    for f in files {
        let abs = std::path::Path::new(&f.path);
        if let Ok(rel) = abs.strip_prefix(root) {
            f.path = rel.to_string_lossy().to_string();
        }
    }
}

/// Map a source path from the tracefile to its crate name.
///
/// Understands the workspace-relative shapes `cargo llvm-cov` emits after
/// [`normalize_paths`] (`src/lib.rs` -> `relurpify-reforged`, `xtask/src/main.rs` ->
/// `xtask`), plus the bare absolute-root form (`/src/lib.rs` -> `relurpify-reforged`).
/// Paths with no `src` component yield `None` and are ignored.
#[must_use]
pub fn crate_of(path: &str) -> Option<String> {
    let comps: Vec<&str> = path.split('/').collect();
    let idx = comps.iter().position(|c| *c == "src")?;
    if idx == 0 || (idx == 1 && comps[0].is_empty()) {
        return Some("relurpify-reforged".to_string());
    }
    Some(comps[idx - 1].to_string())
}

/// Evaluate every listed crate against its floor. `today` is (year, month,
/// day) so the decision is deterministic and testable.
#[must_use]
pub fn evaluate(config: &Config, files: &[FileCov], today: (i64, u32, u32)) -> Report {
    let mut listed: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut unlisted: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for f in files {
        let Some(name) = crate_of(&f.path) else {
            continue;
        };
        if config.crates.contains_key(&name) {
            let e = listed.entry(name).or_insert((0, 0));
            e.0 += f.hit;
            e.1 += f.total;
        } else {
            let e = unlisted.entry(name).or_insert((0, 0));
            e.0 += f.hit;
            e.1 += f.total;
        }
    }

    let mut verdicts = Vec::new();
    for (name, tier) in &config.crates {
        let (hit, total) = listed.get(name.as_str()).copied().unwrap_or((0, 0));
        let floor = config.floors.for_tier(*tier);
        let pct = if total == 0 {
            None
        } else {
            Some(pct_of(hit, total))
        };
        let outcome = decide(config, name, *tier, pct, floor, today);
        verdicts.push(CrateVerdict {
            name: name.clone(),
            tier: *tier,
            hit,
            total,
            pct,
            floor,
            outcome,
        });
    }
    Report { verdicts, unlisted }
}

/// u64 -> f64 for a percentage; precision loss beyond 2^53 hits is
/// meaningless for coverage, so the cast is justified.
#[allow(clippy::cast_precision_loss)]
fn pct_of(hit: u64, total: u64) -> f64 {
    (hit * 100) as f64 / total as f64
}

fn decide(
    config: &Config,
    name: &str,
    tier: Tier,
    pct: Option<f64>,
    floor: f64,
    today: (i64, u32, u32),
) -> Outcome {
    let Some(pct) = pct else {
        return Outcome::Inactive;
    };
    if floor <= 0.0 {
        return Outcome::Reported;
    }
    // A malformed waiver is a hard failure even when the crate passes its
    // floor: a waiver that is not a reduction is not a waiver.
    if let Some(w) = config.waivers.get(name)
        && w.floor >= floor
    {
        return Outcome::Fail {
            detail: format!(
                "line coverage {pct:.1}% vs {} floor {floor:.1}% — CONFIG ERROR: waiver \
                 floor {:.1}% is at or above the permanent floor (a waiver that is not a \
                 reduction is not a waiver)",
                tier.as_str(),
                w.floor
            ),
        };
    }
    if pct >= floor {
        return Outcome::Pass;
    }
    // Below the permanent floor: a valid waiver may cover it.
    let Some(w) = config.waivers.get(name) else {
        return Outcome::Fail {
            detail: format!(
                "line coverage {pct:.1}% is below the {} floor {floor:.1}% (waiver: none)",
                tier.as_str()
            ),
        };
    };
    if w.floor > pct {
        return Outcome::Fail {
            detail: format!(
                "line coverage {pct:.1}% is below the {} floor {floor:.1}% — waiver floor \
                 {:.1}% is above the measurement: measure first, then set the waiver floor \
                 below it",
                tier.as_str(),
                w.floor
            ),
        };
    }
    if w.expires < today {
        return Outcome::Fail {
            detail: format!(
                "line coverage {pct:.1}% is below the {} floor {floor:.1}% — waiver expired \
                 on {} (renew with a reviewed bump, or fix)",
                tier.as_str(),
                fmt_date(w.expires)
            ),
        };
    }
    Outcome::Waived {
        expires: fmt_date(w.expires),
        reason: w.reason.clone(),
    }
}

/// (year, month, day) -> "YYYY-MM-DD".
#[must_use]
pub fn fmt_date(d: (i64, u32, u32)) -> String {
    format!("{}-{:02}-{:02}", d.0, d.1, d.2)
}

/// Today's UTC date from the system clock.
///
/// # Panics
///
/// Panics if the system clock reports a time before 1970-01-01.
#[must_use]
pub fn today() -> (i64, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs();
    // Safe: days since epoch for any real clock is far below i64::MAX.
    #[allow(clippy::cast_possible_wrap)]
    civil_from_days((secs / 86_400) as i64)
}

/// Days since 1970-01-01 -> (year, month, day), proleptic Gregorian.
/// Howard Hinnant's `civil_from_days` algorithm.
// Casts are safe by construction: every intermediate is a non-negative day
// offset bounded by the algorithm's documented ranges ([0, 146_096] etc.),
// and the results fit u32 by definition of the calendar.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation
)]
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146_096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 {
        (mp + 3) as u32
    } else {
        (mp - 9) as u32
    }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse "YYYY-MM-DD" into (year, month, day).
///
/// # Errors
///
/// Errors unless the input is exactly three numeric parts with month in
/// 1..=12 and day in 1..=31 (day-range validation per month is deliberately
/// not done — the gate only needs a stable total ordering of dates).
pub fn parse_iso_date(s: &str) -> Result<(i64, u32, u32), String> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return Err(format!("expected YYYY-MM-DD, got '{s}'"));
    }
    let y: i64 = parts[0].parse().map_err(|_| format!("bad year in '{s}'"))?;
    let m: u32 = parts[1]
        .parse()
        .map_err(|_| format!("bad month in '{s}'"))?;
    let d: u32 = parts[2].parse().map_err(|_| format!("bad day in '{s}'"))?;
    if !(1..=12).contains(&m) {
        return Err(format!("month {m} out of range 1..=12"));
    }
    if !(1..=31).contains(&d) {
        return Err(format!("day {d} out of range 1..=31"));
    }
    Ok((y, m, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config(floors: &str, crates: &str, waivers: &str) -> Config {
        let text = format!("[floors]\n{floors}\n[crates]\n{crates}\n{waivers}");
        Config::parse(&text).expect("valid test config")
    }

    fn file(path: &str, hit: u64, total: u64) -> FileCov {
        FileCov {
            path: path.to_string(),
            hit,
            total,
        }
    }

    #[test]
    fn parses_lcov_with_checksums_and_zeros() {
        let text = "SF:src/lib.rs\nDA:1,1\nDA:2,0\nDA:3,1,md5hash\nend_of_record\nSF:xtask/src/main.rs\nDA:1,0\nend_of_record\n";
        let files = parse_lcov(text).expect("valid lcov");
        assert_eq!(files.len(), 2);
        assert_eq!((files[0].hit, files[0].total), (2, 3));
        assert_eq!((files[1].hit, files[1].total), (0, 1));
    }

    #[test]
    fn lcov_da_outside_record_fails() {
        let err = parse_lcov("DA:1,1\n").expect_err("DA without SF");
        assert!(err.contains("DA outside an SF record"), "{err}");
    }

    #[test]
    fn lcov_truncated_record_fails() {
        let err = parse_lcov("SF:src/lib.rs\nDA:1,1\n").expect_err("no end_of_record");
        assert!(err.contains("truncated"), "{err}");
    }

    #[test]
    fn crate_of_understands_workspace_paths() {
        assert_eq!(
            crate_of("src/lib.rs").as_deref(),
            Some("relurpify-reforged")
        );
        assert_eq!(
            crate_of("src/main.rs").as_deref(),
            Some("relurpify-reforged")
        );
        assert_eq!(crate_of("tests/core.rs"), None);
        assert_eq!(crate_of("xtask/src/main.rs").as_deref(), Some("xtask"));
        assert_eq!(
            crate_of("/src/lib.rs").as_deref(),
            Some("relurpify-reforged")
        );
    }

    #[test]
    fn normalization_makes_absolute_paths_attributable() {
        // llvm-cov emits absolute SF paths; without normalization the root
        // crate's lines land under the checkout dir's basename and the
        // floor passes vacuously.
        let mut files = vec![file("/ws/src/lib.rs", 5, 5)];
        normalize_paths(&mut files, std::path::Path::new("/ws"));
        assert_eq!(files[0].path, "src/lib.rs");
        assert_eq!(
            crate_of(&files[0].path).as_deref(),
            Some("relurpify-reforged")
        );
        // Outside the root: untouched — surfaces as unlisted, never gated.
        let mut other = vec![file("/elsewhere/src/lib.rs", 1, 2)];
        normalize_paths(&mut other, std::path::Path::new("/ws"));
        assert_eq!(other[0].path, "/elsewhere/src/lib.rs");
    }

    #[test]
    fn coverage_above_floor_passes() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 90, 100)], (2026, 12, 18));
        assert_eq!(report.failures(), 0);
        assert!(matches!(report.verdicts[0].outcome, Outcome::Pass));
    }

    #[test]
    fn coverage_below_floor_fails_and_names_the_floor() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 50, 100)], (2026, 12, 18));
        assert_eq!(report.failures(), 1);
        let Outcome::Fail { detail } = &report.verdicts[0].outcome else {
            panic!("expected Fail");
        };
        assert!(detail.contains("below"), "{detail}");
        assert!(detail.contains("floor"), "{detail}");
        assert!(detail.contains("90.0%"), "{detail}");
    }

    #[test]
    fn zero_line_crate_is_inactive() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "",
        );
        let report = evaluate(&cfg, &[file("tests/core.rs", 1, 1)], (2026, 12, 18));
        assert_eq!(report.failures(), 0);
        assert!(matches!(report.verdicts[0].outcome, Outcome::Inactive));
    }

    #[test]
    fn tier3_is_reported_not_gating() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "xtask = \"tier3\"",
            "",
        );
        let report = evaluate(&cfg, &[file("xtask/src/main.rs", 1, 10)], (2026, 12, 18));
        assert_eq!(report.failures(), 0);
        assert!(matches!(report.verdicts[0].outcome, Outcome::Reported));
    }

    #[test]
    fn unlisted_crate_is_measured_but_not_gated() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "",
        );
        let report = evaluate(
            &cfg,
            &[
                file("src/lib.rs", 100, 100),
                file("some-crate/src/other.rs", 0, 10),
            ],
            (2026, 12, 18),
        );
        assert_eq!(report.failures(), 0);
        assert!(report.unlisted.contains_key("some-crate"));
    }

    #[test]
    fn active_waiver_applies() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "[waivers.relurpify-reforged]\nfloor = 85.0\nexpires = \"2027-01-14\"\nreason = \"pending fault cases\"",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 86, 100)], (2026, 12, 18));
        assert_eq!(report.failures(), 0);
        let Outcome::Waived { expires, reason } = &report.verdicts[0].outcome else {
            panic!("expected Waived");
        };
        assert_eq!(expires, "2027-01-14");
        assert!(reason.contains("fault"));
    }

    #[test]
    fn expired_waiver_fails() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "[waivers.relurpify-reforged]\nfloor = 85.0\nexpires = \"2026-12-18\"\nreason = \"pending fault cases\"",
        );
        // Waivers apply ON the expiry date...
        let on_day = evaluate(&cfg, &[file("src/lib.rs", 86, 100)], (2026, 12, 18));
        assert_eq!(on_day.failures(), 0);
        // ...and fail the day after.
        let after = evaluate(&cfg, &[file("src/lib.rs", 86, 100)], (2026, 12, 19));
        assert_eq!(after.failures(), 1);
    }

    #[test]
    fn waiver_floor_at_or_above_permanent_floor_is_a_config_error() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "[waivers.relurpify-reforged]\nfloor = 90.0\nexpires = \"2027-01-14\"\nreason = \"not a reduction\"",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 95, 100)], (2026, 12, 18));
        assert_eq!(
            report.failures(),
            1,
            "malformed waiver fails even when covered"
        );
        let Outcome::Fail { detail } = &report.verdicts[0].outcome else {
            panic!("expected Fail");
        };
        assert!(detail.contains("CONFIG ERROR"), "{detail}");
    }

    #[test]
    fn waiver_floor_above_measurement_fails() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "[waivers.relurpify-reforged]\nfloor = 85.0\nexpires = \"2027-01-14\"\nreason = \"pending fault cases\"",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 50, 100)], (2026, 12, 18));
        assert_eq!(report.failures(), 1);
        let Outcome::Fail { detail } = &report.verdicts[0].outcome else {
            panic!("expected Fail");
        };
        assert!(detail.contains("waiver floor"), "{detail}");
    }

    #[test]
    fn render_mentions_floor_signal_on_failure() {
        let cfg = config(
            "tier1 = 90.0\ntier2 = 80.0\ntier3 = 0.0",
            "relurpify-reforged = \"tier1\"",
            "",
        );
        let report = evaluate(&cfg, &[file("src/lib.rs", 50, 100)], (2026, 12, 18));
        let out = report.render();
        assert!(out.contains("FAIL"), "{out}");
        assert!(out.contains("coverage gate FAILED"), "{out}");
    }

    #[test]
    fn date_round_trip_and_anchors() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        assert_eq!(parse_iso_date("2027-01-14"), Ok((2027, 1, 14)));
        assert!(
            parse_iso_date("2027-1-14").is_ok(),
            "single-digit month is accepted"
        );
        assert!(parse_iso_date("2027-13-01").is_err());
        assert_eq!(fmt_date((2027, 1, 14)), "2027-01-14");
    }
}
