//! The anti-rot gate runner — the port of relurpify's `archcheck`.
//!
//! Machine-enforced architecture: every charter rule is enforced by a gate,
//! not by goodwill, and the gates themselves are policed by the honesty
//! meta-gate ([`honesty`]). Gate grammar (relurpify-flavored):
//!
//! ```text
//! [PASS] vocab: no forbidden language (42 files scanned)
//! [FAIL] vocab: 1 forbidden-language literal(s)
//!   [FAIL] vocab: src/lib.rs:12 carries forbidden language "shim" in a string literal
//! [PASS] All architecture gates passed
//! ```
//!
//! Gates:
//! - `vocab` — string literals carrying shim/compat/stub language
//!   ([`vocab`])
//! - `converter` — same-named types bridged across packages, the forked
//!   type tripwire, with a staleness-enforced allowlist ([`converter`])
//! - `honesty` — the meta-gate that keeps the other gates honest
//!   ([`honesty`])

pub mod converter;
pub mod honesty;
pub mod scan;
pub mod vocab;

use std::collections::HashSet;
use std::path::Path;

/// Gate names accepted by `cargo xtask anti-rot --gate <name>`.
pub const GATES: [&str; 3] = ["vocab", "converter", "honesty"];

/// Run the gates against `root` (the walk root and the location every
/// config path resolves against), optionally restricted to one gate.
/// Returns the process exit code.
pub fn run(root: &Path, only: Option<&str>) -> i32 {
    let mut failed_gates = 0usize;
    let runs = |name: &str| only.is_none_or(|g| g == name);

    let needs_walk = runs("vocab") || runs("converter");
    let (files, warnings) = if needs_walk {
        scan::walk(root)
    } else {
        (Vec::new(), Vec::new())
    };
    for w in &warnings {
        println!("  [warn] anti-rot: unparseable file {w}");
    }

    if runs("vocab") {
        let violations = vocab::check(&files, &vocab::LIVE_EXEMPT);
        if violations.is_empty() {
            println!(
                "[PASS] vocab: no forbidden language ({} files scanned)",
                files.len()
            );
        } else {
            println!(
                "[FAIL] vocab: {} forbidden-language literal(s)",
                violations.len()
            );
            for v in &violations {
                println!(
                    "  [FAIL] vocab: {}:{} carries forbidden language {:?} in a string literal",
                    v.path, v.line, v.pattern
                );
            }
            failed_gates += 1;
        }
    }

    if runs("converter") {
        let allowlist = load_allowlist(root);
        let report = converter::check(&files, &allowlist, &vocab::LIVE_EXEMPT);
        if report.violations.is_empty() && report.stale_allowlist.is_empty() {
            println!(
                "[PASS] converter: no forked-type bridges ({} files scanned)",
                files.len()
            );
        } else {
            failed_gates += 1;
            if !report.violations.is_empty() {
                println!(
                    "[FAIL] converter: {} forked-type bridge(s)",
                    report.violations.len()
                );
                for v in &report.violations {
                    println!("  [FAIL] {v}");
                }
            }
            if !report.stale_allowlist.is_empty() {
                println!(
                    "[FAIL] converter: {} stale allowlist entry(ies) — the list can only shrink",
                    report.stale_allowlist.len()
                );
                for s in &report.stale_allowlist {
                    println!("  [FAIL] converter: stale allowlist entry: {s}");
                }
            }
        }
    }

    if runs("honesty") {
        let fails = honesty::check(root);
        if fails.is_empty() {
            println!("[PASS] honesty: all gate patterns and sources present");
        } else {
            failed_gates += 1;
            println!("[FAIL] honesty: {} dishonest gate(s)", fails.len());
            for f in &fails {
                println!("  [FAIL] {f}");
            }
        }
    }

    if failed_gates == 0 {
        println!("[PASS] All architecture gates passed");
        0
    } else {
        println!("[FAIL] anti-rot: {failed_gates} gate(s) failed");
        1
    }
}

/// Load `xtask/antirot-allowlist.txt`: one exact violation string per line,
/// `#` comments, blank lines skipped. A missing file is an empty allowlist.
fn load_allowlist(root: &Path) -> HashSet<String> {
    let Ok(text) = std::fs::read_to_string(root.join("xtask/antirot-allowlist.txt")) else {
        return HashSet::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}
