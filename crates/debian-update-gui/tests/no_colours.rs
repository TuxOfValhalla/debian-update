//! Every visual value is a token (D84): no source file outside `src/theme/` writes a colour.
//! Looks for `#RRGGBB` / `#RRGGBBAA` literals, `0xRRGGBB` numbers, CSS `rgb(`/`rgba(` and any
//! `Color32::` constant or constructor. Comments are skipped.

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read src")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "theme") {
                continue;
            }
            sources(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

fn hex_run(s: &[u8], from: usize) -> usize {
    s[from..]
        .iter()
        .take_while(|c| c.is_ascii_hexdigit())
        .count()
}

/// The colour literals in one line, as (column, text).
fn colours(line: &str) -> Vec<String> {
    let code = line.split("//").next().unwrap_or_default();
    let b = code.as_bytes();
    let mut found = Vec::new();
    for (i, w) in b.windows(2).enumerate() {
        let run = hex_run(b, i + 1);
        let next_is_word = |n: usize| {
            b.get(i + 1 + n)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        };
        if w[0] == b'#' && (run == 6 || run == 8) && !next_is_word(run) {
            found.push(code[i..i + 1 + run].to_owned());
        }
        if w == b"0x" {
            let run = hex_run(b, i + 2);
            if run == 6 || run == 8 {
                found.push(code[i..i + 2 + run].to_owned());
            }
        }
    }
    for pat in ["Color32::", "rgb(", "rgba("] {
        if code.contains(pat) {
            found.push(pat.to_owned());
        }
    }
    found
}

#[test]
fn the_checker_finds_what_it_must() {
    assert_eq!(colours(r##"let c = "#1793D1";"##), vec!["#1793D1"]);
    assert_eq!(colours("let c = 0x1793D1;"), vec!["0x1793D1"]);
    assert_eq!(colours("let c = Color32::WHITE;"), vec!["Color32::"]);
    assert_eq!(colours("fill: rgb(1,2,3)"), vec!["rgb("]);
    assert!(colours("#[derive(Debug)] // #FFFFFF in a comment").is_empty());
    assert!(colours("fn f(c: Color32) {}").is_empty());
    assert!(colours(r##"r#"<path d="M4 11"/>"#"##).is_empty());
}

#[test]
fn no_colour_is_written_outside_the_theme() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(files.len() >= 8, "found only {files:?}");
    let mut hits = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).expect("read source");
        for (n, line) in text.lines().enumerate() {
            for c in colours(line) {
                hits.push(format!("{}:{}: {c}", f.display(), n + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "colours outside src/theme/:\n{}",
        hits.join("\n")
    );
}
