//! The forbidden-vocabulary gate — the port of relurpify's `shimcheck`.
//!
//! A shim, a compat alias, or a stub is half a migration left in the tree:
//! callers keep depending on it and the owning code never gets fixed. The
//! gate reports STRING LITERALS carrying that language. Comments,
//! identifiers, and concatenations are not literals and are not reported
//! here — the grep layer (`ci/guards.sh`) is the secondary net for evasion
//! via concatenation.
//!
//! The short spelling "compat" is deliberately absent from the substring
//! table: as a substring it cannot be told apart from legitimate feature
//! vocabulary (`openai_compatible`, `api_compat`), so it is matched as a
//! whole word instead — "compat layer" and "back-compat" violate,
//! `api_compat` does not.

use syn::visit::Visit;
use syn::{ExprLit, ItemMod, Lit, Macro};

use super::scan::{self, SourceFile};

/// Vocabulary that marks a compatibility layer: case-insensitive
/// substrings. Matching is substring-based — a word boundary would let
/// "Shim-" and "shimmy" through. Maps the `AGENTS.md` charter lines
/// ("no shims", "no compat", "no minimum viable product") plus the stub
/// half-migration the charter's ancestors forbid. Pinned by
/// `forbidden_table_is_pinned`.
pub const FORBIDDEN: [&str; 5] = [
    "shim",
    "compatibility",
    "stub",
    "backward compatibility",
    "minimum viable product",
];

/// Charter vocabulary that cannot be matched as a substring without
/// swallowing legitimate neighbors: "compat" sits inside
/// `openai_compatible`/`api_compat`, "alias" inside "aliased" — so these
/// are matched as whole words instead. "compat layer" and "back-compat"
/// violate; `api_compat` does not. Pinned by `forbidden_table_is_pinned`.
pub const FORBIDDEN_WORDS: [&str; 4] = ["compat", "alias", "aliases", "mvp"];

/// The exemption table for the live tree.
pub const LIVE_EXEMPT: Exemption = Exemption {
    prefixes: &[
        // The gate tree necessarily contains the vocabulary it forbids:
        // the pattern table in vocab.rs, the violation messages, and the
        // honesty probes. Every other first-party tree is policed.
        "xtask/src/antirot",
        // Vendored mistralrs crates (folders renamed relurpfizz-*): the
        // upstream product's own feature language ("OpenAI-compatible API")
        // is the vocabulary, not a compat layer we added. Charter gates
        // police first-party code; fork drift is managed against upstream.
        "crates/relurpfizz-audio",
        "crates/relurpfizz-quant",
        "crates/relurpfizz-vision",
        "crates/relurpfizz-paged-attn",
        "crates/relurpfizz-flash-attn",
        "crates/relurpfizz-core",
    ],
    files: &[
        // The runner's module doc quotes the gate grammar verbatim
        // ("carries forbidden language \"shim\" in a string literal") —
        // doc comments are string literals in syn's model, and this one is
        // documentation OF the gate, not a layer in the product.
        "xtask/src/antirot.rs",
    ],
};

/// A violation: a literal carrying forbidden language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub path: String,
    pub line: usize,
    pub pattern: String,
}

/// Names the sites a gate deliberately accepts.
///
/// The grep gates this check replaces hid their exceptions in `grep -v`
/// filters: basename filters that silently exempted every file so named
/// anywhere in the tree, with no record of why the exception existed. An
/// `Exemption` states each accepted site explicitly — prefixes match at
/// component boundaries and files are exact paths, never basenames — so a
/// new file beside an exempt one is still policed and every exception is
/// readable at the gate that makes it.
///
/// Prefer no exemption. A gate that accepts nothing cannot be argued with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exemption {
    /// Slash-separated path prefixes matched at component boundaries
    /// relative to the walk root: "a/b" exempts "a/b" and "a/b/c.rs", not
    /// "a/bc".
    pub prefixes: &'static [&'static str],
    /// Exact file paths relative to the walk root.
    pub files: &'static [&'static str],
}

impl Exemption {
    /// Whether `path` sits under an exempted prefix or is an exempted file.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        self.prefixes.iter().any(|p| has_path_prefix(path, p)) || self.files.contains(&path)
    }
}

/// Component-boundary path-prefix test: "a/b" is a prefix of "a/b/c" and
/// "a/b", not of "a/bc".
#[must_use]
pub fn has_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

/// The forbidden pattern a literal value carries, if any. Matching is
/// case-insensitive.
#[must_use]
pub fn forbidden_in(value: &str) -> Option<&'static str> {
    let lower = value.to_lowercase();
    FORBIDDEN
        .iter()
        .copied()
        .find(|p| lower.contains(p))
        .or_else(|| {
            FORBIDDEN_WORDS
                .iter()
                .copied()
                .find(|w| contains_whole_word(&lower, w))
        })
}

/// Whole-word substring test. Word characters are alphanumeric plus `_`,
/// matching the `\b` convention: `api_compat` and "openaicompat" do not
/// contain the whole word "compat"; "back-compat" and "compat layer" do.
#[must_use]
pub fn contains_whole_word(haystack: &str, needle: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(pos) = haystack[from..].find(needle) {
        let start = from + pos;
        let end = start + needle.len();
        let before_word = haystack[..start].chars().next_back().is_some_and(is_word);
        let after_word = haystack[end..].chars().next().is_some_and(is_word);
        if !before_word && !after_word {
            return true;
        }
        from = end;
        if from >= haystack.len() {
            break;
        }
    }
    false
}

/// Report string literals carrying forbidden language in files not covered
/// by `exempt`. Macro interiors (format!/assert!/proptest! bodies) are
/// scanned at the token level; comments, identifiers, and concatenations
/// are not literals and are not reported.
#[must_use]
pub fn check(files: &[SourceFile], exempt: &Exemption) -> Vec<Violation> {
    let mut violations = Vec::new();
    for f in files {
        if exempt.covers(&f.path) {
            continue;
        }
        let mut visitor = VocabVisitor {
            path: &f.path,
            out: Vec::new(),
        };
        visitor.visit_file(&f.file);
        violations.extend(visitor.out);
    }
    violations.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    violations
}

struct VocabVisitor<'a> {
    path: &'a str,
    out: Vec<Violation>,
}

impl VocabVisitor<'_> {
    fn report(&mut self, value: &str, span: proc_macro2::Span) {
        if let Some(pattern) = forbidden_in(value) {
            self.out.push(Violation {
                path: self.path.to_string(),
                line: span.start().line,
                pattern: pattern.to_string(),
            });
        }
    }
}

impl<'ast> Visit<'ast> for VocabVisitor<'_> {
    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        // Inline #[cfg(test)] modules are test code — not scanned.
        if !scan::is_cfg_test_mod(m) {
            syn::visit::visit_item_mod(self, m);
        }
    }

    fn visit_expr_lit(&mut self, expr: &'ast ExprLit) {
        match &expr.lit {
            Lit::Str(s) => self.report(&s.value(), expr.lit.span()),
            Lit::ByteStr(b) => {
                self.report(&String::from_utf8_lossy(&b.value()), expr.lit.span());
            }
            _ => {}
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        // Macro interiors are token streams syn does not parse as
        // expressions; scan their string-literal tokens directly.
        for tt in mac.tokens.clone() {
            if let proc_macro2::TokenTree::Literal(lit) = tt
                && let Some(value) = decode_literal_repr(&lit.to_string())
            {
                self.report(&value, lit.span());
            }
        }
    }
}

/// Decode the source representation of a string-like literal token
/// (`"..."`, `r"..."`, `r#"..."#`, and byte variants) to its value.
/// Char literals, c-strings, and numeric literals yield `None`.
#[must_use]
pub fn decode_literal_repr(repr: &str) -> Option<String> {
    let repr = repr.trim();
    if repr.starts_with("br\"") || repr.starts_with("br#") {
        return Some(raw_inner(repr, 2));
    }
    if repr.starts_with("b\"") {
        return Some(unescape(strip_outer(repr, 1)));
    }
    if repr.starts_with("r\"") || repr.starts_with("r#") {
        return Some(raw_inner(repr, 1));
    }
    if repr.starts_with('"') {
        return Some(unescape(strip_outer(repr, 0)));
    }
    None
}

/// Raw strings carry no escapes: everything between the quote pairs is the
/// value verbatim. `prefix_len` skips the `r`/`br`.
fn raw_inner(repr: &str, prefix_len: usize) -> String {
    let body = &repr[prefix_len..];
    let hashes = body.chars().take_while(|c| *c == '#').count();
    let start = hashes + 1;
    let end = body.len() - hashes - 1;
    body[start..end].to_string()
}

fn strip_outer(repr: &str, prefix: usize) -> &str {
    &repr[prefix + 1..repr.len() - 1]
}

/// Decode Rust string escapes (`\n` `\r` `\t` `\\` `\"` `\'` `\0` `\xNN`
/// `\u{...}`, and the line-continuation backslash). Unknown escapes pass
/// through — this is a vocabulary scan, not a validator: a `\u` not
/// followed by `{` or a `\x` not followed by two hex digits is emitted
/// verbatim, consuming nothing.
#[must_use]
pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('x') => {
                let hex: String = chars.clone().take(2).collect();
                if hex.len() == 2 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    chars.next();
                    chars.next();
                    if let Ok(b) = u8::from_str_radix(&hex, 16) {
                        out.push(char::from(b));
                    }
                } else {
                    out.push('\\');
                    out.push('x');
                }
            }
            Some('u') => {
                // Lookahead on a clone; the real iterator only advances if
                // the full `\u{hex}` shape parses.
                let mut rest = chars.clone();
                let braces = rest.next() == Some('{');
                let mut hex = String::new();
                let mut closed = false;
                for c in rest.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    hex.push(c);
                }
                if braces
                    && closed
                    && let Ok(cp) = u32::from_str_radix(&hex, 16)
                {
                    // Advance the real iterator past '{', hex, and '}'.
                    for _ in 0..2 + hex.chars().count() {
                        chars.next();
                    }
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                    continue;
                }
                out.push('\\');
                out.push('u');
            }
            Some('\n') => {
                for c2 in chars.by_ref() {
                    if !c2.is_whitespace() {
                        out.push(c2);
                        break;
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn fixture(path: &str, src: &str) -> SourceFile {
        SourceFile {
            path: path.to_string(),
            file: syn::parse_str(src).expect("valid fixture"),
        }
    }

    #[test]
    fn forbidden_table_is_pinned() {
        // The grep secondary layer and the honesty probes reference this
        // vocabulary; the table may only grow through a reviewed change.
        assert_eq!(
            FORBIDDEN,
            [
                "shim",
                "compatibility",
                "stub",
                "backward compatibility",
                "minimum viable product"
            ]
        );
        assert_eq!(FORBIDDEN_WORDS, ["compat", "alias", "aliases", "mvp"]);
    }

    #[test]
    fn flags_the_forbidden_vocabulary() {
        for src in [
            "pub const A: &str = \"shim\";",
            "pub const B: &str = \"backward compatibility\";",
            "pub const C: &str = \"stub\";",
            "pub const D: &str = \"Do Not Add A SHIM Here\";",
            "pub const E: &str = \"legacy shim for the old API\";",
        ] {
            let violations = check(&[fixture("src/lib.rs", src)], &Exemption::default());
            assert_eq!(violations.len(), 1, "expected 1 violation for {src}");
        }
    }

    #[test]
    fn allows_the_provider_vocabulary() {
        let src = "pub const OK: &str = \"openai_compatible\";\npub const OK2: &str = \"openaicompat\";\npub const OK3: &str = \"api_compat\";\npub const OK4: &str = \"migration_compat\";\npub const OK5: &str = \"compatible\";";
        assert_eq!(
            check(&[fixture("src/lib.rs", src)], &Exemption::default()).len(),
            0
        );
    }

    #[test]
    fn flags_the_charter_vocabulary() {
        let violations = |src: &str| check(&[fixture("src/lib.rs", src)], &Exemption::default());
        assert_eq!(violations("pub const A: &str = \"compat layer\";").len(), 1);
        assert_eq!(
            violations("pub const B: &str = \"back-compat is still a layer\";").len(),
            1
        );
        assert_eq!(
            violations("pub const C: &str = \"a compat alias\";").len(),
            1
        );
        assert_eq!(
            violations("pub const D: &str = \"a compatibility alias\";").len(),
            1
        );
        assert_eq!(
            violations("pub const E: &str = \"temp alias for the old name\";").len(),
            1
        );
        assert_eq!(
            violations("pub const F: &str = \"ship the Minimum Viable Product first\";").len(),
            1
        );
        assert_eq!(violations("pub const G: &str = \"MVP first\";").len(), 1);
    }

    #[test]
    fn compat_matches_whole_words_only() {
        let violations = |src: &str| check(&[fixture("src/lib.rs", src)], &Exemption::default());
        assert_eq!(violations("pub const C: &str = \"api_compat\";").len(), 0);
        assert_eq!(
            violations("pub const D: &str = \"compact buffer\";").len(),
            0
        );
        // "alias" is whole-word too: "aliased"/"aliasing" pass, the noun
        // does not.
        assert_eq!(
            violations("pub const E: &str = \"the aliased import\";").len(),
            0
        );
        assert_eq!(
            violations("pub const F: &str = \"an alias table\";").len(),
            1
        );
    }

    #[test]
    fn inspects_literals_only() {
        // Comments, identifiers, and concatenations are not literals —
        // the Go gate's own self-test, ported.
        let src = r#"
// shimHelper is only a comment mentioning a shim.
fn shim_helper() -> String {
    // stubbed out on purpose
    "sh".to_string() + "im"
}
"#;
        assert_eq!(
            check(&[fixture("src/a.rs", src)], &Exemption::default()).len(),
            0
        );
    }

    #[test]
    fn macro_interiors_are_scanned() {
        let src = r#"
fn f(x: u64) -> String {
    format!("{} shim", x)
}
"#;
        assert_eq!(
            check(&[fixture("src/a.rs", src)], &Exemption::default()).len(),
            1
        );
    }

    #[test]
    fn raw_and_byte_strings_are_scanned() {
        let violations = |src: &str| check(&[fixture("src/a.rs", src)], &Exemption::default());
        assert_eq!(violations("pub const A: &str = r\"shim\";").len(), 1);
        assert_eq!(violations("pub const B: &str = r#\"stub\"#;").len(), 1);
        assert_eq!(violations("pub const C: &[u8] = b\"stub\";").len(), 1);
        assert_eq!(
            violations("pub const D: &str = \"pre \\\"shim\\\" post\";").len(),
            1,
            "escaped quotes decode correctly"
        );
    }

    #[test]
    fn inline_test_modules_are_not_scanned() {
        let src = r#"
pub fn real() -> &'static str { "fine" }

#[cfg(test)]
mod tests {
    #[test]
    fn fixture_vocabulary() {
        assert_eq!(super::real(), "shim");
    }
}
"#;
        assert_eq!(
            check(&[fixture("src/a.rs", src)], &Exemption::default()).len(),
            0
        );
    }

    #[test]
    fn exemptions_cover_prefixes_and_exact_files_only() {
        let e = Exemption {
            prefixes: &["tooling/arch"],
            files: &["named/special.rs"],
        };
        assert!(e.covers("tooling/arch"));
        assert!(e.covers("tooling/arch/cmd/main.rs"));
        assert!(
            !e.covers("tooling/archx/main.rs"),
            "prefix must match at a component boundary"
        );
        assert!(e.covers("named/special.rs"));
        assert!(
            !e.covers("other/named/special.rs"),
            "files are exact paths, never basenames"
        );
        assert!(
            !Exemption::default().covers("anything.rs"),
            "a zero exemption covers nothing"
        );
    }

    #[test]
    fn live_exemptions_are_load_bearing() {
        // Walks the live tree and asserts the recorded exemptions are doing
        // real work: the gate passes with them, fails without them, and
        // pruning any single entry brings violations back. A decorative
        // exemption — one whose removal changes nothing — is a hole with a
        // comment on it.
        let (files, warnings) = scan::walk(&repo_root());
        assert!(warnings.is_empty(), "unparseable files: {warnings:?}");
        assert!(
            check(&files, &LIVE_EXEMPT).is_empty(),
            "gate must pass on the live tree"
        );
        assert!(
            !check(&files, &Exemption::default()).is_empty(),
            "with no exemptions the gate reports nothing, so the exemptions are untested"
        );
        let prefix_dropped = Exemption {
            prefixes: &[],
            files: LIVE_EXEMPT.files,
        };
        assert!(
            !check(&files, &prefix_dropped).is_empty(),
            "prefix exemption is decorative: dropping it changes nothing"
        );
        for f in LIVE_EXEMPT.files {
            let file_dropped = Exemption {
                prefixes: LIVE_EXEMPT.prefixes,
                files: &[],
            };
            assert!(
                !check(&files, &file_dropped).is_empty(),
                "file exemption {f} is decorative: dropping it changes nothing"
            );
        }
    }

    #[test]
    fn whole_word_matcher_boundaries() {
        assert!(contains_whole_word("the compat layer", "compat"));
        assert!(contains_whole_word("compat", "compat"));
        assert!(contains_whole_word("(compat)", "compat"));
        assert!(!contains_whole_word("api_compat", "compat"));
        assert!(!contains_whole_word("compact", "compat"));
        assert!(!contains_whole_word("compatcompat", "compat"));
        assert!(!contains_whole_word("", "compat"));
    }

    #[test]
    fn unescape_decodes_rust_escapes() {
        assert_eq!(unescape(r"a\nb"), "a\nb");
        assert_eq!(unescape(r#"say \"hi\""#), "say \"hi\"");
        assert_eq!(unescape(r"\t\x41\u{1F600}"), "\tA\u{1F600}");
        assert_eq!(
            unescape("\\unknown"),
            "\\unknown",
            "unknown escapes pass through"
        );
        assert_eq!(decode_literal_repr("\"shim\""), Some("shim".to_string()));
        assert_eq!(decode_literal_repr("r#\"stub\"#"), Some("stub".to_string()));
        assert_eq!(decode_literal_repr("b\"stub\""), Some("stub".to_string()));
        assert_eq!(decode_literal_repr("'c'"), None);
        assert_eq!(decode_literal_repr("42"), None);
    }
}
