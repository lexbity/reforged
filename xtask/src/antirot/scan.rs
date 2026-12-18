//! Shared scanning infrastructure for the anti-rot gates — the port of
//! relurpify's `gatescan`: walk `.rs` sources, parse them with syn, and
//! hand the parsed files to the gates. Test code (`tests/` directories and
//! inline `#[cfg(test)]` modules) is excluded by default, mirroring the Go
//! gate's `_test.go` skip.

use std::fs;
use std::path::{Path, PathBuf};

/// Directory names never analyzed at any depth: caches, checkouts, build
/// output. Also skipped: dot-directories, `tests/` (integration-test
/// code — the test-code exemption below), and `devdocs/` (the gitignored
/// documentation scratchpad — reference copies and stripped code live
/// there, and a scratchpad is not evidence).
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "dist",
    "vendor",
    "node_modules",
    "tests",
    "devdocs",
];

/// A parsed source file.
pub struct SourceFile {
    /// Path relative to the walk root, slash-separated.
    pub path: String,
    pub file: syn::File,
}

/// Walk `root` recursively and parse every `.rs` file. Returns the parsed
/// files (sorted by path for deterministic output) plus per-file warnings.
/// Parse failures warn and continue: a gate that aborts on one unreadable
/// file stops policing the rest of the tree.
#[must_use]
pub fn walk(root: &Path) -> (Vec<SourceFile>, Vec<String>) {
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    walk_dir(root, root, &mut files, &mut warnings);
    files.sort_by(|a, b| a.path.cmp(&b.path));
    (files, warnings)
}

fn walk_dir(root: &Path, dir: &Path, files: &mut Vec<SourceFile>, warnings: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        warnings.push(format!("unreadable directory {} — skipped", dir.display()));
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().to_string());
        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) || name.starts_with('.') {
                continue;
            }
            walk_dir(root, &path, files, warnings);
        } else if std::path::Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            match fs::read_to_string(&path) {
                Ok(src) => match syn::parse_file(&src) {
                    Ok(file) => files.push(SourceFile { path: rel, file }),
                    Err(e) => warnings.push(format!("{rel}: {e}")),
                },
                Err(e) => warnings.push(format!("{rel}: {e}")),
            }
        }
    }
}

/// True for a module declared with a `#[cfg(test)]`-family attribute
/// (token-text heuristic). Documented limit, in the safe direction: a
/// `cfg(any(test, feature = "x"))` module is skipped too, and test code
/// escaping the filter is policed rather than exempted.
#[must_use]
pub fn is_cfg_test_mod(m: &syn::ItemMod) -> bool {
    m.attrs.iter().any(|a| match &a.meta {
        syn::Meta::List(list) => {
            a.path().is_ident("cfg") && list.tokens.to_string().contains("test")
        }
        _ => false,
    })
}
