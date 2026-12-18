no minimum viable product
no compat
no alias
no shims

# Enforcement
Every rule above is a gate, not a convention (`just gate` runs them all):

- `cargo xtask anti-rot` — forbidden-vocabulary string literals (shim /
  compat / stub / alias / MVP vocabulary, AST-scanned), the forked-type
  converter tripwire, and the gate-honesty meta-gate
- `bash ci/guards.sh` — structural guards (test delivery, dbg!, bare
  is_err/is_ok, workflow lint)
- `just cov-check` — the coverage floor

An exemption is a debt the next contributor pays interest on: every entry
is load-bearing, and the gates' own tests fail when one stops being needed.
A rule you cannot break by accident is a preference.
