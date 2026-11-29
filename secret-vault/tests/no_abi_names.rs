// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LR-185 abi-names (busbar-release LINT-RULES): the plugin's source names no ABI type. The SDK's typed trait and its
//! adapter own the wire, so an ABI swap changes no line here. The scan is busbar-release's (`abi_names`), lexical:
//! comments and string literals are left out, and `tests` directories and `*tests.rs` files are skipped.

const MODULES: &[&str] = &[
    "records", "ffi", "types", "call", "wire", "__wire", "bridge", "tag",
];
const ITEMS: &[&str] = &[
    "Call",
    "RawOut",
    "Status",
    "HostFns",
    "Host",
    "ChainBytes",
    "Reply",
];

/// The code words of `src` with their line and whether `::` follows, comments and literals left out.
fn words(src: &str) -> Vec<(usize, String, bool)> {
    let (mut out, mut line, mut chars) = (Vec::new(), 1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => while chars.next_if(|c| *c != '\n').is_some() {},
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => while chars.next().is_some_and(|c| c != '\'') {},
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut hashes = 0;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    chars.next();
                    skip_string(&mut chars, &mut line, hashes);
                    continue;
                }
                let mut look = chars.clone();
                out.push((
                    line,
                    word,
                    look.next() == Some(':') && look.next() == Some(':'),
                ));
            }
            _ => {}
        }
    }
    out
}

fn skip_string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    line: &mut usize,
    hashes: usize,
) {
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

fn scan(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan(&path, found);
            }
            continue;
        }
        if !name.ends_with(".rs") || name.ends_with("tests.rs") {
            continue;
        }
        let words = words(&std::fs::read_to_string(&path).expect("a source file"));
        for (i, (line, word, path_next)) in words.iter().enumerate() {
            let need_need =
                *path_next && word == "need" && words.get(i + 1).is_some_and(|w| w.1 == "need");
            if (*path_next && MODULES.contains(&word.as_str()))
                || ITEMS.contains(&word.as_str())
                || need_need
            {
                found.push(format!("{}:{line}: names `{word}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_abi_type() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
