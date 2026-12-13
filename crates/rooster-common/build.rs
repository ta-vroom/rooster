use std::env;
use std::fs;
use std::path::PathBuf;

const DOC_FILES: &[&str] = &["rooster.1.md", "rooster.toml.5.md", "rooster.cmdline.7.md"];

fn rewrite_link_target(target: &str) -> &str {
    match target {
        "rooster.1.md" => "crate::docs::cli",
        "rooster.toml.5.md" => "crate::config",
        "rooster.cmdline.7.md" => "crate::cmdline",
        other => other,
    }
}

fn push_escaped_char(out: &mut String, ch: char) {
    match ch {
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '[' => out.push_str(r"\["),
        ']' => out.push_str(r"\]"),
        _ => out.push(ch),
    }
}

fn transform_prose_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_backticks = false;

    while i < bytes.len() {
        let ch = line[i..].chars().next().expect("valid utf-8 boundary");
        let ch_len = ch.len_utf8();

        if ch == '`' {
            in_backticks = !in_backticks;
            out.push('`');
            i += ch_len;
            continue;
        }

        if !in_backticks && ch == '[' {
            // Preserve Markdown links [label](target) while rewriting local .md targets.
            if let Some(close_bracket_rel) = line[i + 1..].find(']') {
                let close_bracket = i + 1 + close_bracket_rel;
                let label = &line[i + 1..close_bracket];
                if !label.contains('[')
                    && line[close_bracket + 1..].starts_with('(')
                    && let Some(close_paren_rel) = line[close_bracket + 2..].find(')')
                {
                    let target = &line[close_bracket + 2..close_bracket + 2 + close_paren_rel];
                    out.push('[');
                    out.push_str(label);
                    out.push_str("](");
                    out.push_str(rewrite_link_target(target));
                    out.push(')');
                    i = close_bracket + 2 + close_paren_rel + 1;
                    continue;
                }
            }
        }

        if in_backticks {
            out.push(ch);
        } else {
            push_escaped_char(&mut out, ch);
        }
        i += ch_len;
    }

    out
}

fn transform_for_rustdoc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_fence = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<!-- man:") && trimmed.ends_with("-->") {
            continue;
        }
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_fence {
            out.push_str(line);
            out.push('\n');
            continue;
        }

        out.push_str(&transform_prose_line(line));
        out.push('\n');
    }

    out
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let docs_dir = manifest_dir.join("../../docs");

    for name in DOC_FILES {
        let src = docs_dir.join(name);
        println!("cargo:rerun-if-changed={}", src.display());
        let raw = fs::read_to_string(&src)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", src.display()));
        let transformed = transform_for_rustdoc(&raw);
        let dest = out_dir.join(name);
        fs::write(&dest, transformed)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", dest.display()));
    }
}
