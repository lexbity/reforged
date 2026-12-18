//! xtask — repository tooling.
//!
//! `cov-check`: the coverage-floor gate. Reads the lcov tracefile written by
//! `cargo llvm-cov --lcov`, evaluates it against `xtask/coverage.toml`
//! (tiered per-crate floors + expiring waivers), and exits non-zero below
//! floor. No third-party coverage service — CI is the only consumer.
//!
//! `anti-rot`: the machine-enforced architecture gates (relurpify port) —
//! forbidden vocabulary, forked-type tripwire, and the gate-honesty
//! meta-gate.

mod antirot;
mod config;
mod cov;

use std::path::PathBuf;
use std::process::exit;

const DEFAULT_LCOV: &str = "target/llvm-cov/lcov.info";
const DEFAULT_CONFIG: &str = "xtask/coverage.toml";
const USAGE: &str = "usage: cargo xtask cov-check [--lcov <path>] [--config <path>] [--today YYYY-MM-DD]\n       cargo xtask anti-rot [--root <dir>] [--gate vocab|converter|honesty]";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("cov-check") => cov_check(&args[1..]),
        Some("anti-rot") => anti_rot(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

struct Opts {
    lcov: PathBuf,
    conf: PathBuf,
    today: Option<(i64, u32, u32)>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut opts = Opts {
        lcov: PathBuf::from(DEFAULT_LCOV),
        conf: PathBuf::from(DEFAULT_CONFIG),
        today: None,
    };
    // Every known flag takes exactly one value.
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lcov" => opts.lcov = PathBuf::from(flag_value(args, i, "--lcov")?),
            "--config" => opts.conf = PathBuf::from(flag_value(args, i, "--config")?),
            "--today" => {
                let raw = flag_value(args, i, "--today")?;
                opts.today = Some(cov::parse_iso_date(&raw).map_err(|e| format!("--today: {e}"))?);
            }
            other => return Err(format!("unknown flag '{other}'\n{USAGE}")),
        }
        i += 2;
    }
    Ok(opts)
}

fn flag_value(args: &[String], i: usize, flag: &str) -> Result<String, String> {
    args.get(i + 1)
        .cloned()
        .ok_or_else(|| format!("flag {flag} needs a value"))
}

struct AntiRotOpts {
    root: PathBuf,
    gate: Option<String>,
}

fn parse_anti_rot_opts(args: &[String]) -> Result<AntiRotOpts, String> {
    let mut opts = AntiRotOpts {
        root: PathBuf::from("."),
        gate: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => opts.root = PathBuf::from(flag_value(args, i, "--root")?),
            "--gate" => {
                let g = flag_value(args, i, "--gate")?;
                if !antirot::GATES.contains(&g.as_str()) {
                    return Err(format!(
                        "unknown gate '{g}' (expected one of: {})",
                        antirot::GATES.join(", ")
                    ));
                }
                opts.gate = Some(g);
            }
            other => return Err(format!("unknown flag '{other}'\n{USAGE}")),
        }
        i += 2;
    }
    Ok(opts)
}

fn anti_rot(args: &[String]) -> i32 {
    let opts = match parse_anti_rot_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    antirot::run(&opts.root, opts.gate.as_deref())
}

fn cov_check(args: &[String]) -> i32 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let lcov_text = match std::fs::read_to_string(&opts.lcov) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cov-check: cannot read {}: {e}", opts.lcov.display());
            eprintln!(
                "(run `just cov` first: cargo llvm-cov --lcov --output-path target/llvm-cov/lcov.info)"
            );
            return 2;
        }
    };
    let conf_text = match std::fs::read_to_string(&opts.conf) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cov-check: cannot read {}: {e}", opts.conf.display());
            return 2;
        }
    };
    let cfg = match config::Config::parse(&conf_text) {
        Ok(c) => c,
        Err(e) => {
            println!("CONFIG ERROR: {e}");
            return 1;
        }
    };
    let mut files = match cov::parse_lcov(&lcov_text) {
        Ok(f) => f,
        Err(e) => {
            println!("LCOV ERROR: {e}");
            return 1;
        }
    };
    // SF: paths are absolute; make them workspace-relative for crate
    // attribution. The gate always runs from the workspace root (the
    // justfile recipes and CI both invoke it there).
    let root = match std::env::current_dir() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cov-check: cannot determine workspace root (cwd): {e}");
            return 2;
        }
    };
    cov::normalize_paths(&mut files, &root);
    let today = opts.today.unwrap_or_else(cov::today);
    let report = cov::evaluate(&cfg, &files, today);
    println!("{}", report.render());
    i32::from(report.failures() > 0)
}
