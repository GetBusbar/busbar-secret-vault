// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LR-185 abi-names (busbar-release LINT-RULES): the plugin's source names no SDK wire path, so an ABI swap changes no
//! line here (the SDK's typed trait and adapter own the wire). The scan is busbar-release's `abi_names`: paths rooted
//! at `busbar_plugin_sdk`, written out or grouped, and paths rooted at any name a `use` or `extern crate` binds to the
//! SDK or one of its modules (an `as` alias, a `self` import, a plain module import, in any file of either crate); a
//! glob that brings a banned name into scope is banned too. A plugin's own names are its own. Comments and string
//! literals are left out, and `tests` directories and `*tests.rs` files are skipped.

use std::collections::BTreeSet;

/// The SDK's crate name: every banned path starts here.
const ROOT: &str = "busbar_plugin_sdk";

/// First segments under the root a plugin may not name: the wire modules.
const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

/// Two-segment paths a plugin may not name: a kind's tags, the host table, the raw NEED surface.
const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

/// Items a plugin may not name directly under the root: the call and out shapes, the status, the host table.
const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Glob,
}

/// A name a `use` binds, and the SDK path it stands for: the root or one module under it, the only paths a later
/// `name::…` can extend into a banned one.
type Bindings = BTreeSet<(String, Vec<String>)>;

/// What a walk of a path tree saw: each banned path with its line, and the names its leaves bind.
#[derive(Default)]
struct Walk {
    found: Vec<(usize, String)>,
    bound: Bindings,
}

/// The SDK paths `word` stands for: the root's own name, and every path a `use` bound it to.
fn rooted(word: &str, bound: &Bindings) -> Vec<Vec<String>> {
    let mut roots: Vec<Vec<String>> = bound
        .iter()
        .filter(|(name, _)| name == word)
        .map(|(_, path)| path.clone())
        .collect();
    if word == ROOT {
        roots.push(vec![ROOT.to_owned()]);
    }
    roots
}

/// Each banned SDK path in `toks`, with its 1-based line (`busbar_plugin_sdk::records`, `..::secret::tag`), read
/// through the names `bound` holds.
fn scan(toks: &[(usize, Tok)], bound: &Bindings) -> Vec<(usize, String)> {
    let mut walk = Walk::default();
    for (i, (_, tok)) in toks.iter().enumerate() {
        let Tok::Word(word) = tok else { continue };
        if toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path) {
            for mut prefix in rooted(word, bound) {
                walk_tree(toks, i + 2, &mut prefix, &mut walk);
            }
        }
    }
    walk.found
}

/// Adds to `bound` the names the `use` and `extern crate` items in `toks` bind to SDK paths, read through what
/// `bound` already holds (an alias of an alias, a re-export named through `crate::`).
fn bind_uses(toks: &[(usize, Tok)], bound: &mut Bindings) {
    for (i, (_, tok)) in toks.iter().enumerate() {
        let tree = match (tok, toks.get(i + 1).map(|t| &t.1)) {
            (Tok::Word(kw), _) if kw == "use" => i + 1,
            (Tok::Word(kw), Some(Tok::Word(krate))) if kw == "extern" && krate == "crate" => i + 2,
            _ => continue,
        };
        let mut walk = Walk::default();
        use_tree(toks, tree, bound, &mut walk);
        bound.append(&mut walk.bound);
    }
}

/// The use-tree at `toks[at..]`, from its first segment: the root or a bound name (a leading `::`, `crate`, `self`
/// or `super` is passed over); returns the index past it.
fn use_tree(toks: &[(usize, Tok)], at: usize, bound: &Bindings, walk: &mut Walk) -> usize {
    match toks.get(at) {
        Some((_, Tok::Path)) => use_tree(toks, at + 1, bound, walk),
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => i = use_tree(toks, i, bound, walk).max(i + 1),
                }
            }
            i
        }
        Some((_, Tok::Word(word))) => {
            let then_path = toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path);
            if then_path && matches!(word.as_str(), "crate" | "self" | "super") {
                return use_tree(toks, at + 2, bound, walk);
            }
            let mut end = at + 1;
            for mut prefix in rooted(word, bound) {
                end = if then_path {
                    walk_tree(toks, at + 2, &mut prefix, walk)
                } else {
                    leaf(toks, at, &prefix, walk)
                };
            }
            end
        }
        _ => at,
    }
}

/// The path tree at `toks[at..]` under `prefix` (never empty: the root comes first); returns the index past it.
fn walk_tree(toks: &[(usize, Tok)], at: usize, prefix: &mut Vec<String>, walk: &mut Walk) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            // `self` in a group names the group's own path.
            let own = seg != "self";
            if own {
                prefix.push(seg.clone());
                if banned(&prefix[1..]) {
                    walk.found.push((*line, prefix.join("::")));
                }
            }
            let end = if own && toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, walk)
            } else {
                leaf(toks, at, prefix, walk)
            };
            if own {
                prefix.pop();
            }
            end
        }
        Some((line, Tok::Glob)) => {
            if globbed(&prefix[1..]) {
                walk.found
                    .push((*line, format!("{}::*", prefix.join("::"))));
            }
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, walk);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

/// Binds the name of the path ending at `toks[at]` (its last segment, or the `as` alias after it) to `prefix`;
/// returns the index past it. Only the root and its modules are kept, and `_` binds nothing.
fn leaf(toks: &[(usize, Tok)], at: usize, prefix: &[String], walk: &mut Walk) -> usize {
    let alias = match (toks.get(at + 1), toks.get(at + 2)) {
        (Some((_, Tok::Word(kw))), Some((_, Tok::Word(alias)))) if kw == "as" => Some(alias),
        _ => None,
    };
    if let Some(name) = alias.or(prefix.last()) {
        if name != "_" && prefix.len() <= 2 {
            walk.bound.insert((name.clone(), prefix.to_vec()));
        }
    }
    if alias.is_some() {
        at + 3
    } else {
        at + 1
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Whether `path::*` brings a banned name into scope: anything under the root, or under a module a pair bans a name
/// in (a banned module is already banned by name).
fn globbed(path: &[String]) -> bool {
    match path {
        [] => true,
        [first] => PAIRS.iter().any(|(module, _)| *module == first.as_str()),
        _ => false,
    }
}

/// Words, `::`, `*`, braces and commas with their line; comments and string, char and raw-string literals left out.
fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Glob)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br" | "cr")
                    && matches!(chars.peek(), Some('#' | '"'))
                {
                    let mut look = chars.clone();
                    let mut hashes = 0;
                    while look.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if look.peek() == Some(&'"') {
                        for _ in 0..hashes {
                            chars.next();
                        }
                        chars.next();
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    if word == "r" && hashes == 1 {
                        chars.next();
                        let mut raw_ident = String::new();
                        while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                            raw_ident.push(c);
                        }
                        if !raw_ident.is_empty() {
                            out.push((line, Tok::Word(raw_ident)));
                            continue;
                        }
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// Past the next `end` (counting lines).
fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

/// Past a string literal's closing quote (and `hashes` `#` for a raw one), counting lines.
fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

/// Every banned SDK path in `sources` (name, text), as `name:line: names ...`. The names `use` binds are gathered
/// across all of them first, until no item binds anything new, so an alias or re-export in one file counts in another.
fn scan_sources(sources: &[(String, String)]) -> Vec<String> {
    let toks: Vec<_> = sources.iter().map(|(_, src)| tokens(src)).collect();
    let mut bound = Bindings::new();
    loop {
        let before = bound.len();
        for t in &toks {
            bind_uses(t, &mut bound);
        }
        if bound.len() == before {
            break;
        }
    }
    let mut found = Vec::new();
    for ((name, _), t) in sources.iter().zip(&toks) {
        for (line, sdk_path) in scan(t, &bound) {
            found.push(format!("{name}:{line}: names `{sdk_path}`"));
        }
    }
    found
}

fn sources_in(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                sources_in(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            let src = std::fs::read_to_string(&path).expect("a source file");
            out.push((path.display().to_string(), src));
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut sources = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        sources_in(&std::path::Path::new(krate).join("src"), &mut sources);
    }
    let found = scan_sources(&sources);
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

/// The scan's own negative cases: a wire path written out or grouped, and one reached through a glob, an alias, a
/// `self` import, a plain module import, `extern crate`, an alias of an alias, or another file's re-export.
#[test]
fn the_scan_finds_a_wire_path_however_it_is_named() {
    let named = |files: &[&str]| {
        let sources: Vec<(String, String)> = files
            .iter()
            .enumerate()
            .map(|(i, src)| (format!("f{i}.rs"), (*src).to_owned()))
            .collect();
        scan_sources(&sources)
    };
    for files in [
        &["use busbar_plugin_sdk::records::tag;"][..],
        &["use ::busbar_plugin_sdk::bridge;"],
        &["use busbar_plugin_sdk::{fail::Fail, secret::tag};"],
        &["fn f() { let _ = busbar_plugin_sdk::Status::Ok; }"],
        &["use busbar_plugin_sdk::*;\nfn f() { let _ = records::tag::CONFIG; }"],
        &["use busbar_plugin_sdk::{fail::Fail, *};"],
        &["use busbar_plugin_sdk::need::*;"],
        &["use busbar_plugin_sdk as sdk;\nfn f() { let _ = sdk::records::tag::CONFIG; }"],
        &["use busbar_plugin_sdk::{self as sdk};\nfn f() -> sdk::Status { todo!() }"],
        &["use busbar_plugin_sdk::secret as kind;\nfn f() { let _ = kind::tag::CONFIG; }"],
        &["use busbar_plugin_sdk::need;\nfn f(_: need::need::NeedErr) {}"],
        &["use busbar_plugin_sdk::need::{self};\nfn f(_: need::ChainBytes) {}"],
        &["extern crate busbar_plugin_sdk as sdk;\nuse sdk::host::HostFns;"],
        &["use busbar_plugin_sdk as sdk;\nuse sdk as again;\nuse again::ffi;"],
        &[
            "pub use busbar_plugin_sdk as sdk;",
            "use crate::sdk::{wire};",
        ],
        &["fn f() { let _ = r#type; }\nuse busbar_plugin_sdk::records::tag;"],
    ] {
        assert!(!named(files).is_empty(), "{files:?}");
    }
    // What a plugin may write: the typed surface by path, group, alias or glob, and names of its own.
    let allowed = named(&[
        "use busbar_plugin_sdk::fail::{failed::{F_LIMIT}, refused::*, Fail};\n\
         use busbar_plugin_sdk::typed::{Settled as Sink, *};\n\
         use busbar_plugin_sdk::secure as guarded;\n\
         use super::*;\n\
         fn f(x: u8) -> u8 { let _ = r#type; let _ = guarded::SecureVec::new(); let _ = Fail::x(); x * 2 }\n\
         mod records { pub mod tag {} }\n\
         fn g() { let _ = records::tag::X; }",
    ]);
    assert!(allowed.is_empty(), "{allowed:?}");
}
