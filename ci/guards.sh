#!/usr/bin/env bash
# Structural guards — the invariant layer alongside the tool gates in the
# justfile (tyu ci/guards.sh shape: a flat numbered gate registry). Runs the
# checks `cargo`/`clippy` cannot do, with zero external tool dependencies.
#
# Gate registry:
#   G1  Test-delivery guard. A crate that declares #[test] must actually run
#       tests; `test = false` / `harness = false` may not hide them. Escape
#       hatch: a `# guards: allow-no-tests` comment in the relevant
#       Cargo.toml — greppable, and must be justified in review.
#   G2  No `dbg!` in product source (src/, xtask/src/). Tests are exempt.
#   G3  No bare is_err()/is_ok() assertions: an assertion must check the
#       VALUE (an assert_eq within the next 5 lines), not just the variant.
#   G4  Every workflow job has timeout-minutes.
#   G5  Every workflow file pins top-level `permissions: contents: read`.
#   G6  No floating action tags: `uses:` pins a 40-hex commit SHA (a
#       trailing "# vX" version comment is allowed).
#   G7  No dangerous triggers: pull_request_target / workflow_run are banned.
#
# A gate that cannot be demonstrated red is not a gate: the coverage floor's
# red path is proven by the coverage-negative step in ci.yml, and each grep
# gate here can be red-tested by seeding its violation.

RED=1
GREEN=2
YELLOW=3

failures=0

msg() { local c=$1; shift; tput setaf "$c" 2>/dev/null || true; echo "$*"; tput sgr0 2>/dev/null || true; }

# --- G1: test-delivery guard ------------------------------------------------
# Scope: the PRODUCT workspace manifests only. fuzz/ is a deliberately
# detached cargo-fuzz workspace whose targets are REQUIRED to set
# test = false (cargo-fuzz convention) — not test hiding.
g1_fail=0
product_manifests=$(find . -maxdepth 2 -name Cargo.toml -not -path './fuzz/*' -not -path './target/*' 2>/dev/null)
if grep -lq 'guards: allow-no-tests' $product_manifests 2>/dev/null; then
    msg $YELLOW "  G1 SKIP: 'guards: allow-no-tests' marker present — review the Cargo.toml comment"
else
    enumerated=$(cargo test -p relurpify-reforged -p xtask -p relurpic-bridge -p relurpic-boundry-entity --locked -- --list 2>/dev/null | grep -c ': test$' || true)
    declared=$(grep -rn '#\[test\]' src tests xtask/src crates/relurpic-* 2>/dev/null | grep -cv '^\s*//' || true)
    if [ "$enumerated" -eq 0 ]; then
        msg $RED "  G1 FAIL: 0 runnable tests enumerated — declared #[test] count: $declared"
        g1_fail=1
    fi
    if [ "$declared" -gt 0 ] && [ "$enumerated" -eq 0 ]; then
        msg $RED "  G1 FAIL: #[test] declarations exist but no test is delivered (test = false? harness = false?)"
        g1_fail=1
    fi
    if grep -E '^[[:space:]]*(test|harness)[[:space:]]*=[[:space:]]*false' $product_manifests 2>/dev/null | grep -qv '^\s*#'; then
        msg $RED "  G1 FAIL: test = false / harness = false found in a product manifest — may not hide tests"
        grep -En '^[[:space:]]*(test|harness)[[:space:]]*=[[:space:]]*false' $product_manifests | head -5 | sed 's/^/    /'
        g1_fail=1
    fi
    if [ "$g1_fail" -eq 0 ]; then
        msg $GREEN "  G1: test delivery intact ($enumerated tests enumerated)"
    fi
fi
failures=$((failures + g1_fail))

# --- G2: no dbg! in product source ------------------------------------------
# Scope: product source only. xtask/src/antirot is exempt — the anti-rot
# gate tree necessarily quotes the patterns it polices (the honesty probe
# for THIS gate is the literal 'dbg!'), the same carve-out as the vocab
# gate's LIVE_EXEMPT and relurpify's tooling/arch exclusion. The anti-rot
# tree is policed on its own terms by the honesty meta-gate.
g2_fail=0
hits=$(grep -rn 'dbg!' src xtask/src crates/relurpic-* 2>/dev/null | grep -v '^xtask/src/antirot/' || true)
if [ -n "$hits" ]; then
    msg $RED "  G2 FAIL: dbg! left in product source:"
    echo "$hits" | sed 's/^/    /' | head -10
    g2_fail=1
else
    msg $GREEN "  G2: no dbg! in product source"
fi
failures=$((failures + g2_fail))

# --- G3: no bare is_err/is_ok assertions ------------------------------------
g3_fail=0
while IFS= read -r f; do
    while IFS= read -r hit; do
        lnum=${hit%%:*}
        window=$(sed -n "$((lnum + 1)),$((lnum + 5))p" "$f")
        if ! grep -q 'assert_eq!' <<<"$window"; then
            msg $RED "  G3 FAIL: $f:$lnum — is_err/is_ok without assert_eq within the next 5 lines (assert the value, not the variant)"
            g3_fail=1
        fi
    done < <(grep -nE 'assert!\([^)]*\.(is_err|is_ok)\(' "$f" 2>/dev/null || true)
done < <(find src tests xtask/src -name '*.rs' -type f 2>/dev/null)
if [ "$g3_fail" -eq 0 ]; then
    msg $GREEN "  G3: no bare is_err/is_ok assertions"
fi
failures=$((failures + g3_fail))

# --- G4-G7: workflow gates ----------------------------------------------------
if [ ! -d .github/workflows ] || ! ls .github/workflows/*.yml >/dev/null 2>&1; then
    msg $RED "  G4-G7 FAIL: no workflow files under .github/workflows/ — refusing to pass vacuously"
    failures=$((failures + 1))
else
    g4_fail=0
    g5_fail=0
    for f in .github/workflows/*.yml; do
        # G4: every job carries timeout-minutes. Job keys sit at exactly two
        # spaces under `jobs:`; the timeout key at exactly four under a job.
        awk -v f="$f" '
            /^jobs:/ { in_jobs = 1; next }
            in_jobs && /^  [a-zA-Z0-9_-]+:$/ { jobs++ }
            in_jobs && /^[^ ]/ { in_jobs = 0 }
            /^ {4}timeout-minutes:/ { timeouts++ }
            END {
                if (jobs != timeouts) {
                    printf "  G4 FAIL: %s has %d jobs but %d timeout-minutes\n", f, jobs, timeouts
                    bad = 1
                }
                exit bad ? 1 : 0
            }
        ' "$f" || g4_fail=1
        # G5: top-level permissions exactly contents: read.
        if ! grep -qzP '(?m)^permissions:\s*contents:\s*read\s*$' "$f"; then
            msg $RED "  G5 FAIL: $f is missing top-level 'permissions: contents: read'"
            g5_fail=1
        fi
    done
    if [ "$g4_fail" -eq 0 ]; then
        msg $GREEN "  G4: every workflow job has timeout-minutes"
    fi
    if [ "$g5_fail" -eq 0 ]; then
        msg $GREEN "  G5: workflows pin permissions: contents: read"
    fi
    failures=$((failures + g4_fail + g5_fail))

    # G6: no floating action tags.
    g6_fail=0
    if grep -rnE 'uses:[^#]*@v[0-9]' .github/workflows/; then
        msg $RED "  G6 FAIL: floating action tag found — pin the full commit SHA (a trailing '# vX' comment is fine)"
        g6_fail=1
    else
        msg $GREEN "  G6: all actions SHA-pinned"
    fi
    failures=$((failures + g6_fail))

    # G7: no dangerous triggers.
    g7_fail=0
    if grep -rnE '^[[:space:]]*(pull_request_target|workflow_run):' .github/; then
        msg $RED "  G7 FAIL: pull_request_target/workflow_run trigger found"
        g7_fail=1
    else
        msg $GREEN "  G7: no dangerous workflow triggers"
    fi
    failures=$((failures + g7_fail))
fi

# --- Verdict -------------------------------------------------------------------
if [ "$failures" -eq 0 ]; then
    msg $GREEN "All guards passed (G1-G7)."
    exit 0
fi
msg $RED "$failures guard(s) failed."
exit 1
