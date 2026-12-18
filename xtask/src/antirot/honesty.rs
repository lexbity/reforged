//! The gate-honesty meta-gate — the port of relurpify's
//! `check-gates-honest`.
//!
//! A fence pattern is itself text, and text can be edited: the weakest
//! link in any gate system is the gate. This gate verifies that the other
//! gates still bite.
//!
//! Recipe-level wiring is probed through `just -n <recipe>`, which expands
//! the recipe the way it would actually run — a pattern deleted from a
//! recipe, a recipe pointed at another tool, or a target renamed all fail
//! here. The enforcement text of `ci/guards.sh` (which is not a just
//! recipe, so `just -n` cannot see into it) is probed by reading the
//! script — from HERE, not from guards.sh itself: a probe can never
//! satisfy its own test because the probe text and the policed text live
//! in different files. Gate sources must exist on disk.
//!
//! The regress stops at this meta-gate: nothing polices this probe table.
//! The probes target other files' expanded recipes and text, so no probe
//! can satisfy itself.

use std::path::Path;
use std::process::Command;

/// (justfile recipe, pattern that must survive, why it matters)
const RECIPE_PROBES: &[(&str, &str, &str)] = &[
    ("fmt", "--check", "rustfmt must stay in check mode"),
    ("clippy", "-D warnings", "clippy warnings must stay denied"),
    ("test", "--locked", "first-party tests must run locked"),
    ("cov", "cargo llvm-cov", "the coverage source of truth"),
    (
        "cov-check",
        "cargo xtask cov-check",
        "the coverage floor gate is wired",
    ),
    ("guards", "ci/guards.sh", "the structural guards are wired"),
    (
        "anti-rot",
        "cargo xtask anti-rot",
        "the anti-rot gates are wired",
    ),
    // The G0 aggregate must keep every member.
    ("gate", "cargo fmt", "G0 keeps fmt"),
    ("gate", "cargo clippy", "G0 keeps clippy"),
    ("gate", "cargo test", "G0 keeps tests"),
    ("gate", "ci/guards.sh", "G0 keeps the guards"),
    ("gate", "cargo xtask anti-rot", "G0 keeps anti-rot"),
    (
        "ci-extras-supply-chain",
        "cargo deny check",
        "supply-chain gate: deny",
    ),
    (
        "ci-extras-supply-chain",
        "cargo audit",
        "supply-chain gate: audit",
    ),
    (
        "ci-extras-coverage",
        "just cov-check",
        "coverage floors run in G1",
    ),
    ("msrv", "cargo +1.98.1", "the MSRV gate is wired"),
    ("fuzz-build", "fuzz build", "the fuzz drift gate is wired"),
];

/// (file, pattern, why) — enforcement text policed verbatim.
const FILE_PATTERNS: &[(&str, &str, &str)] = &[
    ("ci/guards.sh", "dbg!", "G2 bans dbg! in product source"),
    (
        "ci/guards.sh",
        "is_err|is_ok",
        "G3 bans bare variant-only assertions",
    ),
    (
        "ci/guards.sh",
        "allow-no-tests",
        "G1's escape hatch is a reviewed marker, not a filter",
    ),
    (
        "ci/guards.sh",
        "timeout-minutes",
        "G4 requires a timeout on every workflow job",
    ),
    (
        "ci/guards.sh",
        "permissions:",
        "G5 pins workflow permissions to contents: read",
    ),
    ("ci/guards.sh", "@v[0-9]", "G6 bans floating action tags"),
    (
        "ci/guards.sh",
        "pull_request_target",
        "G7 bans dangerous workflow triggers",
    ),
    (
        ".github/workflows/ci.yml",
        "coverage-negative",
        "the coverage floor's red path is proven in CI",
    ),
    (
        ".github/workflows/ci.yml",
        "contents: read",
        "CI pins permissions to contents: read",
    ),
    (
        "xtask/coverage.toml",
        "tier1",
        "the floor table defines the tier-1 floor",
    ),
    ("deny.toml", "[licenses]", "cargo-deny polices licenses"),
    (
        "rust-toolchain.toml",
        "llvm-tools-preview",
        "the coverage toolchain component is pinned",
    ),
];

/// Gate sources and configs that must exist on disk.
const GATE_SOURCES: &[&str] = &[
    "justfile",
    "ci/guards.sh",
    "xtask/src/antirot.rs",
    "xtask/src/antirot/scan.rs",
    "xtask/src/antirot/vocab.rs",
    "xtask/src/antirot/converter.rs",
    "xtask/src/antirot/honesty.rs",
    "xtask/coverage.toml",
    "xtask/antirot-allowlist.txt",
    "deny.toml",
    "rust-toolchain.toml",
    ".github/workflows/ci.yml",
    ".github/dependabot.yml",
    "fuzz/fuzz_targets/api_smoke.rs",
];

/// The honesty verdict: one failure line per dishonest or missing gate.
#[must_use]
pub fn check(root: &Path) -> Vec<String> {
    let mut fails = Vec::new();

    for (recipe, pattern, note) in RECIPE_PROBES {
        match just_dry_run(root, recipe) {
            Err(e) => fails.push(format!(
                "honesty: cannot dry-run `just -n {recipe}`: {e} — gate honesty is \
                 unverifiable without just (fail closed)"
            )),
            Ok(out) if !out.contains(pattern) => fails.push(format!(
                "honesty: justfile recipe '{recipe}' lost its '{pattern}' pattern ({note})"
            )),
            Ok(_) => {}
        }
    }

    for (path, pattern, note) in FILE_PATTERNS {
        match std::fs::read_to_string(root.join(path)) {
            Err(e) => fails.push(format!("honesty: cannot read {path}: {e}")),
            Ok(text) if !text.contains(pattern) => {
                fails.push(format!(
                    "honesty: {path} lost its '{pattern}' pattern ({note})"
                ));
            }
            Ok(_) => {}
        }
    }

    for path in GATE_SOURCES {
        if !root.join(path).exists() {
            fails.push(format!(
                "honesty: gate source {path} is missing from the tree"
            ));
        }
    }

    fails
}

fn just_dry_run(root: &Path, recipe: &str) -> Result<String, String> {
    let out = Command::new("just")
        .arg("-n")
        .arg(recipe)
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    // just prints dry-run plans to STDERR; search both streams so the
    // probe cannot be defeated by a stream switch.
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        return Err(text.trim().to_string());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn live_tree_is_honest() {
        let fails = check(&repo_root());
        assert!(
            fails.is_empty(),
            "meta-gate failures on the live tree: {fails:?}"
        );
    }

    #[test]
    fn no_probe_policizes_its_own_file() {
        // The regress stops at the meta-gate — and it must stop honestly:
        // no text-pattern probe reads this module's own file, or the probe
        // would satisfy itself.
        for (path, _, _) in FILE_PATTERNS {
            assert!(
                !path.contains("antirot"),
                "probe {path} policizes the gate tree"
            );
        }
    }

    #[test]
    fn every_probe_names_a_real_thing() {
        // Static sanity: recipe probes name recipes that exist in the
        // justfile; file probes name paths that exist in the tree.
        let root = repo_root();
        let justfile = std::fs::read_to_string(root.join("justfile")).expect("justfile");
        for (recipe, _, _) in RECIPE_PROBES {
            let at_line_start = format!("\n{recipe}");
            assert!(
                justfile.contains(&at_line_start),
                "recipe probe references missing recipe '{recipe}'"
            );
        }
        for (path, _, _) in FILE_PATTERNS {
            assert!(
                root.join(path).exists(),
                "file probe references missing path {path}"
            );
        }
    }

    #[test]
    fn a_weakened_recipe_fails_the_gate() {
        // Red path: a recipe that dropped its pattern is detected.
        let tmp = std::env::temp_dir().join("antirot-honesty-negative");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("tmp dir");
        std::fs::write(
            tmp.join("justfile"),
            "clippy:\n    cargo clippy --workspace\n",
        )
        .expect("write justfile");
        let fails = check(&tmp);
        assert!(
            fails
                .iter()
                .any(|f| f.contains("lost its") && f.contains("-D warnings")),
            "expected the clippy probe to fail: {fails:?}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
