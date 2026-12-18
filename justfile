# Gate recipes — the single source of gate truth. CI
# (.github/workflows/ci.yml) is a thin caller of these exact recipes, so
# CI == local (run `just ci-gate` to reproduce CI).
#
# Gate ladder:
#   G0 (`gate`)   fmt + clippy + test + structural guards + anti-rot gates.
#                 The fast gate; run it before every push.
#   G1 (`ci-gate`) G0 + supply chain (doc/deny/audit) + coverage floors
#                 + MSRV + fuzz build/smoke. What CI runs on merges.
#
# No git hooks are installed by policy — gating lives in CI, not pre-push.

# First-party package scope: the gate recipes police OUR code. The vendored
# mistralrs crates (relurpfizz-* folders) are upstream code — they get fmt/
# clippy/tests/coverage from the fork's own standards, not from this
# workspace's charter gates. crates/relurpfizz-core is detached entirely
# pending the agent-engine strip (devdocs/agent-strip-plan.md).
first-party := "-p relurpify-reforged -p xtask -p relurpic-bridge -p relurpic-boundry-entity"

set shell := ["bash", "-cu"]

default: gate

# Run rustfmt in check mode over first-party crates only.
fmt:
    cargo fmt {{first-party}} -- --check

# Run clippy with warnings escalated to errors (all + pedantic from
# [workspace.lints] become hard errors here).
clippy:
    cargo clippy {{first-party}} --all-targets --locked -- -D warnings

# Run all workspace tests. On failure, the failed-test lines are appended to
# $GITHUB_STEP_SUMMARY in CI and the full log is kept in target/last-test.log.
test:
    #!/usr/bin/env bash
    set -o pipefail
    mkdir -p target
    if ! cargo test {{first-party}} --locked 2>&1 | tee target/last-test.log; then
        if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
            {
                echo "### cargo test — failed tests"
                echo '```'
                grep -E "FAILED$|panicked at|failures:$|^error" target/last-test.log | head -50
                echo '```'
            } >> "$GITHUB_STEP_SUMMARY"
        fi
        exit 1
    fi

# Structural guards (tyu-style numbered gate registry: test delivery, dbg!,
# bare is_err/is_ok, workflow lint).
guards:
    bash ci/guards.sh

# Machine-enforced architecture gates (relurpify port): forbidden vocabulary
# in string literals, the forked-type converter tripwire, and the
# gate-honesty meta-gate that keeps all of the above honest.
anti-rot:
    cargo xtask anti-rot

# tyu pipeline — self-contained toolchain from the pinned submodule.
# No global tyu install: the submodule's rust-toolchain.toml pins
# nightly-2026-09-29 for this build; binaries land in
# vendor/tyu/target/release. External prerequisites: fasm + ld (see doctor).
tyu-toolchain:
    cd vendor/tyu && cargo build --release -p tyu-compiler -p tyu
    @echo "tyu toolchain ready: vendor/tyu/target/release/{tyu,tyu-compiler}"

# End-to-end proof of the compile-to-runtime pipeline: build the green and
# red smoke fixtures to native hosted images with the submodule toolchain
# and assert the smoke contract (green exits 0; red traps CONTRACT_FAIL=20).
tyu-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    bins="$PWD/vendor/tyu/target/release"
    [ -x "$bins/tyu" ] || { echo "tyu toolchain missing - run: just tyu-toolchain"; exit 2; }
    out="$PWD/target/tyu-smoke"
    rm -rf "$out"
    "$bins/tyu" build fixtures/tyu/hello.mod --target=x86_64-unknown-linux-gnu --out-dir="$out"
    "$out/image.elf"
    echo "tyu smoke: green image exited 0"
    red_out="$PWD/target/tyu-smoke-red"
    rm -rf "$red_out"
    set +e
    "$bins/tyu" build fixtures/tyu/bad.mod --target=x86_64-unknown-linux-gnu --out-dir="$red_out"
    "$red_out/image.elf"
    rc=$?
    set -e
    if [ "$rc" -ne 20 ]; then
        echo "tyu smoke RED PATH FAILED: bad.mod image exited $rc (want 20 / CONTRACT_FAIL)"
        exit 1
    fi
    echo "tyu smoke: red image trapped CONTRACT_FAIL (20) as required"
    "$bins/tyu" platform lint reforged
    pack_out="$PWD/target/tyu-smoke-pack"
    rm -rf "$pack_out"
    "$bins/tyu" build fixtures/tyu/hello.mod --platform=reforged --out-dir="$pack_out"
    "$pack_out/image.elf"
    echo "tyu smoke: reforged platform pack built and ran the fixture"

# G0 — local fast gate: fmt + clippy + test + guards + anti-rot. Ends with
# gc so the artifacts of one gate run do not accumulate into the next.
gate: fmt clippy test guards anti-rot
    @echo "G0 passed (fmt + clippy + test + guards + anti-rot)."
    @just gc

# Reclaim disk: remove fully-regenerable build artifacts (flavite's gc
# discipline, dev-scale). The instrumented coverage run is a SECOND full
# target dir (target/llvm-cov-target) and the largest offender; the detached
# fuzz build tree, incremental caches, rendered docs, and fuzz crash
# artifacts follow. Everything removed here is rebuilt on demand by the
# recipes that need it. Nothing under fuzz/corpus (tracked evidence) or
# target/last-test.log (failure evidence) is touched.
gc:
    #!/usr/bin/env bash
    set -euo pipefail
    du_of() { if [ -d "$1" ]; then du -sh "$1" | cut -f1; else echo "absent"; fi; }
    before=$(du_of target)
    rm -rf target/llvm-cov-target target/doc target/debug/incremental
    rm -rf fuzz/target fuzz/artifacts fuzz/coverage
    # vendor/tyu/target is NOT touched: the tyu toolchain built from the
    # pinned submodule is pipeline infrastructure (tyu-smoke depends on it),
    # not scratch. Remove it manually for a full toolchain rebuild.
    after=$(du_of target)
    fuzz_after=$(du_of fuzz/target)
    echo "gc: target/ ${before} -> ${after}; fuzz/target -> ${fuzz_after}"

# Build first-party documentation with warnings as errors.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc {{first-party}} --no-deps --locked

# MSRV build: check against the workspace rust-version (NOT the pinned
# toolchain).
msrv:
    rustup toolchain install 1.98.1 --profile minimal
    cargo +1.98.1 check {{first-party}} --locked

# Generate the lcov tracefile the coverage gate consumes.
cov lcov="target/llvm-cov/lcov.info":
    mkdir -p target/llvm-cov
    cargo llvm-cov {{first-party}} --locked --lcov --output-path {{lcov}}

# Coverage check (the floor gate): requires lcov from `just cov`. On failure
# the checker output is appended to $GITHUB_STEP_SUMMARY in CI.
cov-check lcov="target/llvm-cov/lcov.info":
    #!/usr/bin/env bash
    set -euo pipefail
    if ! out=$(cargo xtask cov-check --lcov {{lcov}} 2>&1); then
        echo "$out" >&2
        if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
            {
                echo "### cov-check FAILED (below floor or waiver expired)"
                echo '```'
                echo "$out" | tail -30
                echo '```'
            } >> "$GITHUB_STEP_SUMMARY"
        fi
        exit 1
    fi
    echo "$out"

# Compile every fuzz target — the drift gate (nightly + cargo-fuzz required).
fuzz-build:
    cd fuzz && cargo +nightly-2026-09-29 fuzz build

# Short fuzz run over every target, tracked seeds only (nightly + cargo-fuzz).
fuzz-smoke:
    cd fuzz && cargo +nightly-2026-09-29 fuzz run api_smoke -- -max_total_time=20

# G1 extras group 1 — doc + deny + audit. Cheap, no big build; runs on PRs too.
ci-extras-supply-chain:
    @echo "=== G1: doc build ==="
    just doc
    @echo "=== G1: cargo-deny ==="
    cargo deny check
    @echo "=== G1: cargo-audit ==="
    # Justified ignores mirror deny.toml [advisories].ignore (keep in sync):
    # RUSTSEC-2026-0192 ttf-parser unmaintained via bevy->winit; the eight
    # zip 7.4.0 advisories are candle-core 0.10.2's (fix = candle release
    # with zip >= 9, semver-incompatible until then).
    cargo audit \
        --ignore RUSTSEC-2026-0192 \
        --ignore RUSTSEC-2026-0367 \
        --ignore RUSTSEC-2026-0368 \
        --ignore RUSTSEC-2026-0369 \
        --ignore RUSTSEC-2026-0429 \
        --ignore RUSTSEC-2026-0545 \
        --ignore RUSTSEC-2026-0546 \
        --ignore RUSTSEC-2026-0547 \
        --ignore RUSTSEC-2026-0548

# G1 extras group 2 — instrumented coverage build + floors. gc after the
# check: the instrumented tree is reclaimable once the tracefile exists.
ci-extras-coverage lcov="target/llvm-cov/lcov.info":
    @echo "=== G1: coverage ==="
    just cov {{lcov}}
    just cov-check {{lcov}}
    @just gc

# G1 extras group 3 — MSRV + fuzz build + fuzz smoke. gc after the smoke:
# fuzz/target is a detached full build tree.
ci-extras-msrv-fuzz:
    @echo "=== G1: MSRV build ==="
    just msrv
    @echo "=== G1: fuzz build (all targets compile) ==="
    just fuzz-build
    @echo "=== G1: fuzz smoke ==="
    just fuzz-smoke
    @just gc

# G1 — the CI gate: G0 + all extras. What `ci.yml` runs, locally.
ci-gate: gate ci-extras-supply-chain ci-extras-coverage ci-extras-msrv-fuzz
    @echo "G1 passed."

# Verify the local toolchain matches the gates' expectations (check-only;
# installs happen lazily through the pins/recipes themselves).
doctor:
    #!/usr/bin/env bash
    set -euo pipefail
    rc=0
    for t in just cargo-llvm-cov cargo-deny cargo-audit cargo-fuzz fasm ld; do
        if ! command -v "$t" >/dev/null 2>&1; then
            echo "MISSING: $t — see README (Development) for install"
            rc=1
            continue
        fi
        # cargo-llvm-cov only speaks through the cargo proxy.
        if [ "$t" = "cargo-llvm-cov" ]; then
            v="$(cargo llvm-cov --version 2>/dev/null | head -1)"
        else
            v="$("$t" --version 2>/dev/null | head -1)"
        fi
        echo "ok: $t ($v)"
    done
    exit "$rc"
