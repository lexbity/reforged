//! The forked-type tripwire — the port of relurpify's converter gate.
//!
//! Flags functions whose signature converts between two types that share
//! the SAME simple name but come from DIFFERENT packages — e.g.
//! `fn to_spec(in: &wire::Spec) -> Spec`. Such a converter is the reliable
//! signature of a type that was FORKED across a package boundary: two
//! structurally identical definitions plus a translation layer between
//! them. It is the worst form of duplication (you maintain two definitions
//! AND a bridge), and the fix is to collapse the type to a single owner,
//! not to bridge it.
//!
//! Signature-based, not import-based and not name-based: the function name
//! is irrelevant, only the bridging signature matters. This is a heuristic
//! tripwire — a genuine representation converter between two distinct types
//! that happen to share a simple name is the documented exception, and is
//! allowlisted under `xtask/antirot-allowlist.txt`. The allowlist is
//! staleness-enforced: fixing a violation without removing its entry fails
//! the gate, so the list can only shrink.

use std::collections::HashSet;

use syn::visit::Visit;
use syn::{FnArg, ImplItemFn, ItemFn, ItemMod, ReturnType, Signature, TraitItemFn, Type};

use super::scan::{self, SourceFile};
use super::vocab::Exemption;

/// A named type reference as written: optional package qualifier plus
/// simple type name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TypeRef {
    qual: String,
    name: String,
}

impl TypeRef {
    fn display(&self) -> String {
        if self.qual.is_empty() {
            self.name.clone()
        } else {
            format!("{}::{}", self.qual, self.name)
        }
    }
}

/// Outcome of the converter gate on a set of files.
#[derive(Debug, Default)]
pub struct Report {
    /// Violations after the allowlist is applied — the gate failures.
    pub violations: Vec<String>,
    /// Allowlist entries matching no live violation: stale, and themselves
    /// gate failures. Fixing a violation without removing its entry fails
    /// the gate, so the list can only shrink.
    pub stale_allowlist: Vec<String>,
}

/// Crate roots whose written qualifier means "this crate, not another
/// package": `crate`/`self`/`super`/`Self` and empty are local, and
/// `std`/`core`/`alloc` name the standard library, not a forked sibling.
fn normalize_qual(qual: &str) -> String {
    match qual {
        "" | "crate" | "self" | "super" | "Self" | "std" | "core" | "alloc" => String::new(),
        other => other.to_string(),
    }
}

/// Named type references appearing directly in a type expression,
/// unwrapping references, pointers, parens, and tuple returns. Generic
/// types (`Vec<T>`, `Option<T>`, `HashMap<K, V>`) are ignored — collections
/// and converters, not identity carriers, like the Go gate ignores slices
/// and maps.
fn type_refs_of(ty: &Type, out: &mut Vec<TypeRef>) {
    match ty {
        Type::Reference(r) => type_refs_of(&r.elem, out),
        Type::Ptr(p) => type_refs_of(&p.elem, out),
        Type::Paren(p) => type_refs_of(&p.elem, out),
        Type::Tuple(t) => t.elems.iter().for_each(|e| type_refs_of(e, out)),
        Type::Path(p) if p.qself.is_none() => {
            let segs = &p.path.segments;
            let last = segs
                .last()
                .unwrap_or_else(|| unreachable!("paths have >= 1 segment"));
            if last.arguments.is_none() {
                let qual = if segs.len() == 1 {
                    String::new()
                } else {
                    segs.first()
                        .unwrap_or_else(|| unreachable!("len >= 2"))
                        .ident
                        .to_string()
                };
                out.push(TypeRef {
                    qual: normalize_qual(&qual),
                    name: last.ident.to_string(),
                });
            }
        }
        _ => {}
    }
}

/// Check all function signatures for cross-package same-name bridges.
/// `allowlist` holds the exact violation strings accepted temporarily;
/// `exempt` skips vendored trees wholesale (same table the vocab gate
/// uses — vendor prefixes stay policed by review against upstream).
#[must_use]
pub fn check(files: &[SourceFile], allowlist: &HashSet<String>, exempt: &Exemption) -> Report {
    let mut live = Vec::new();
    for f in files {
        if exempt.covers(&f.path) {
            continue;
        }
        let crate_name = crate::cov::crate_of(&f.path).unwrap_or_else(|| "unknown".to_string());
        let mut visitor = ConvVisitor {
            crate_name: &crate_name,
            out: Vec::new(),
        };
        visitor.visit_file(&f.file);
        live.extend(visitor.out);
    }
    live.sort();
    live.dedup();
    let violations = live
        .iter()
        .filter(|v| !allowlist.contains(*v))
        .cloned()
        .collect();
    let stale_allowlist = allowlist
        .iter()
        .filter(|e| !live.contains(e))
        .cloned()
        .collect();
    Report {
        violations,
        stale_allowlist,
    }
}

struct ConvVisitor<'a> {
    crate_name: &'a str,
    out: Vec<String>,
}

impl ConvVisitor<'_> {
    fn check_sig(&mut self, sig: &Signature) {
        let mut params = Vec::new();
        for arg in &sig.inputs {
            if let FnArg::Typed(pt) = arg {
                type_refs_of(&pt.ty, &mut params);
            }
        }
        let mut results = Vec::new();
        if let ReturnType::Type(_, ty) = &sig.output {
            type_refs_of(ty, &mut results);
        }
        for p in &params {
            for r in &results {
                if p.name == r.name && p.qual != r.qual {
                    self.out.push(format!(
                        "converter: {}::{} bridges {}→{} (same type name, different \
                         package — collapse the forked type to one owner)",
                        self.crate_name,
                        sig.ident,
                        p.display(),
                        r.display()
                    ));
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for ConvVisitor<'_> {
    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        // Inline #[cfg(test)] modules are test code — not scanned.
        if !scan::is_cfg_test_mod(m) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        self.check_sig(&f.sig);
        syn::visit::visit_item_fn(self, f);
    }

    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        self.check_sig(&f.sig);
        syn::visit::visit_impl_item_fn(self, f);
    }

    fn visit_trait_item_fn(&mut self, f: &'ast TraitItemFn) {
        self.check_sig(&f.sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(path: &str, src: &str) -> SourceFile {
        SourceFile {
            path: path.to_string(),
            file: syn::parse_str(src).expect("valid fixture"),
        }
    }

    fn violations(src: &str) -> Vec<String> {
        check(
            &[fixture("src/lib.rs", src)],
            &HashSet::new(),
            &Exemption::default(),
        )
        .violations
    }

    #[test]
    fn flags_cross_package_same_name() {
        let src = r"
mod wire {
    pub struct Event;
}
pub struct Event;

pub fn to_event(e: wire::Event) -> Event {
    Event
}
";
        let v = violations(src);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("relurpify-reforged::to_event"), "{v:?}");
        assert!(v[0].contains("wire::Event→Event"), "{v:?}");
        assert!(v[0].contains("collapse the forked type"), "{v:?}");
    }

    #[test]
    fn ignores_same_package_and_distinct_names() {
        let src = r"
pub struct Spec;

// same package both sides — a legit defensive clone, not a fork
pub fn clone_spec(in_: &Spec) -> Spec { Spec }

// different type names — a legit constructor, not a converter
pub struct Config;
pub fn new_spec(cfg: &Config) -> Spec { Spec }
";
        assert!(violations(src).is_empty(), "{:?}", violations(src));
    }

    #[test]
    fn ignores_generics_but_unwraps_refs_and_tuples() {
        let src = r"
mod wire {
    pub struct Event;
}
pub struct Event;

// Vec<wire::Event> is a collection, not an identity carrier — ignored.
pub fn wrap(v: Vec<wire::Event>) -> Event { Event }

// references are unwrapped: &wire::Event -> Event is still a bridge.
pub fn unwrap_ref(e: &wire::Event) -> Event { Event }

// tuple returns are inspected component-wise.
pub fn both(e: wire::Event) -> (Event, u64) { (Event, 0) }
";
        let v = violations(src);
        assert_eq!(v.len(), 2, "unwrap_ref and both, but not wrap: {v:?}");
    }

    #[test]
    fn std_aliases_are_not_forks() {
        let src = r"
pub fn render(s: std::string::String) -> String { s }
pub fn lose(s: String) -> core::fmt::Result { Ok(()) }
";
        assert!(violations(src).is_empty(), "{:?}", violations(src));
    }

    #[test]
    fn trait_and_impl_methods_are_checked() {
        let src = r"
mod wire {
    pub struct Event;
}
pub struct Event;

pub trait EventSource {
    fn materialize(e: &wire::Event) -> Event;
}

impl EventSource for Event {
    fn materialize(e: &wire::Event) -> Event { Event }
}

impl wire::Event {
    pub fn from_local(e: &Event) -> wire::Event { wire::Event }
}
";
        let v = violations(src);
        // Trait sig, impl method, and the inherent impl are checked;
        // trait+impl materialize dedup to one identical fact.
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(
            v.iter()
                .any(|s| s.contains("relurpify-reforged::materialize")),
            "{v:?}"
        );
        assert!(
            v.iter()
                .any(|s| s.contains("relurpify-reforged::from_local")),
            "{v:?}"
        );
    }

    #[test]
    fn respects_allowlist() {
        let src = r"
mod wire { pub struct Event; }
pub struct Event;
pub fn to_event(e: wire::Event) -> Event { Event }
";
        let report = check(
            &[fixture("src/lib.rs", src)],
            &HashSet::new(),
            &Exemption::default(),
        );
        assert_eq!(report.violations.len(), 1);
        let mut allow = HashSet::new();
        allow.insert(report.violations[0].clone());
        let suppressed = check(&[fixture("src/lib.rs", src)], &allow, &Exemption::default());
        assert_eq!(suppressed.violations.len(), 0);
        assert_eq!(suppressed.stale_allowlist.len(), 0);
    }

    #[test]
    fn stale_allowlist_entries_fail_the_gate() {
        // Fixing a violation without removing its entry is itself a
        // failure: the list can only shrink.
        let src = "pub fn unrelated() {}\n";
        let mut allow = HashSet::new();
        allow.insert(
            "converter: relurpify-reforged::ghost bridges wire::Event→Event (gone)".to_string(),
        );
        let report = check(&[fixture("src/lib.rs", src)], &allow, &Exemption::default());
        assert_eq!(report.violations.len(), 0);
        assert_eq!(report.stale_allowlist.len(), 1);
    }
}
