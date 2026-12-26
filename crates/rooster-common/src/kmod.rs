use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

/// Length of a literal modalias key including the bus and hardware identifiers.
pub fn sub_prefix_len_for_bus(bus: &str) -> usize {
    match bus {
        "pci" => 22, // "pci:v0000XXXXd0000YYYY"
        "usb" => 14, // "usb:vXXXXpYYYY"
        "hid" => 9,  // "hid:bXXXX"
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDep {
    pub path: String,
    pub deps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SoftDep {
    pub pre: Vec<String>,
    pub post: Vec<String>,
}

/// Normalizes a kernel module name or filename without allocating when already normalized:
/// strips directory prefix, strips `.ko`/`.ko.zst`/`.ko.gz`/`.ko.xz`, replaces `-` with `_`.
pub fn normalize_mod_name_cow(name: &str) -> Cow<'_, str> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let stripped = base
        .strip_suffix(".ko.zst")
        .or_else(|| base.strip_suffix(".ko.gz"))
        .or_else(|| base.strip_suffix(".ko.xz"))
        .or_else(|| base.strip_suffix(".ko"))
        .unwrap_or(base);
    if stripped.contains('-') {
        Cow::Owned(stripped.replace('-', "_"))
    } else {
        Cow::Borrowed(stripped)
    }
}

/// Normalizes a kernel module name or filename:
/// strips directory prefix, strips `.ko`/`.ko.zst`/`.ko.gz`/`.ko.xz`, replaces `-` with `_`.
pub fn normalize_mod_name(name: &str) -> String {
    normalize_mod_name_cow(name).into_owned()
}

/// Normalizes a module path inside `modules.dep` to end with `.ko` (stripping `.gz`/`.zst`/`.xz`).
pub fn normalize_ko_path(path: &str) -> String {
    path.strip_suffix(".zst")
        .or_else(|| path.strip_suffix(".gz"))
        .or_else(|| path.strip_suffix(".xz"))
        .unwrap_or(path)
        .to_string()
}

/// Parses `modules.dep` into a map keyed by normalized module name.
pub fn parse_modules_dep(content: &str) -> HashMap<String, ModuleDep> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((mod_path, deps_str)) = line.split_once(':') else {
            continue;
        };
        let mod_path = mod_path.trim();
        let mod_name = normalize_mod_name(mod_path);
        let deps = deps_str
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(normalize_mod_name)
            .collect();
        map.insert(
            mod_name,
            ModuleDep {
                path: mod_path.to_string(),
                deps,
            },
        );
    }
    map
}

/// Parses `modules.alias` into `(modalias_pattern, normalized_module_name)` pairs.
pub fn parse_modules_alias(content: &str) -> Vec<(String, String)> {
    let mut aliases = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else { continue };
        if kind != "alias" {
            continue;
        }
        let (Some(pattern), Some(mod_name)) = (parts.next(), parts.next()) else {
            continue;
        };
        aliases.push((pattern.to_string(), normalize_mod_name(mod_name)));
    }
    aliases
}

/// Parses `modules.softdep` into a map keyed by normalized module name.
pub fn parse_modules_softdep(content: &str) -> HashMap<String, SoftDep> {
    let mut map: HashMap<String, SoftDep> = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 || tokens[0] != "softdep" {
            continue;
        }
        let target = normalize_mod_name(tokens[1]);
        let entry = map.entry(target).or_default();
        let mut mode = "";
        for &tok in &tokens[2..] {
            match tok {
                "pre:" => mode = "pre",
                "post:" => mode = "post",
                name => {
                    let norm = normalize_mod_name(name);
                    match mode {
                        "pre" => entry.pre.push(norm),
                        "post" => entry.post.push(norm),
                        _ => {}
                    }
                }
            }
        }
    }
    map
}

/// Parses `modules.builtin` into a set of normalized module names.
pub fn parse_modules_builtin(content: &str) -> HashSet<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(normalize_mod_name)
        .collect()
}

/// Pure-Rust fnmatch-style glob matcher supporting `*`, `?`, and `[...]` character classes
/// (including negation `[!...]` / `[^...]` and ranges `[a-z]`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_bytes(pattern.as_bytes(), text.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_chars(&p, &t)
}

fn glob_match_bytes(p: &[u8], t: &[u8]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'[' {
            if let Some((matched, next_pi)) = match_char_class_bytes(&p[pi + 1..], t[ti]) {
                if matched {
                    pi = pi + 1 + next_pi;
                    ti += 1;
                    continue;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                star_ti += 1;
                ti = star_ti;
                pi = sp + 1;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

fn match_char_class_bytes(p: &[u8], ch: u8) -> Option<(bool, usize)> {
    if p.is_empty() {
        return None;
    }
    let mut i = 0;
    let negate = if p[0] == b'!' || p[0] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let start = i;
    while i < p.len() {
        if p[i] == b']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn glob_match_chars(p: &[char], t: &[char]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p[pi + 1..], t[ti]) {
                if matched {
                    pi = pi + 1 + next_pi;
                    ti += 1;
                    continue;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                star_ti += 1;
                ti = star_ti;
                pi = sp + 1;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

fn match_char_class(p: &[char], ch: char) -> Option<(bool, usize)> {
    if p.is_empty() {
        return None;
    }
    let mut i = 0;
    let negate = if p[0] == '!' || p[0] == '^' {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let start = i;
    while i < p.len() {
        if p[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_names() {
        assert_eq!(normalize_mod_name("usb-storage"), "usb_storage");
        assert_eq!(
            normalize_mod_name("kernel/drivers/nvme/host/nvme-core.ko.zst"),
            "nvme_core"
        );
        assert_eq!(normalize_mod_name("ext4.ko.gz"), "ext4");
        assert_eq!(
            normalize_ko_path("kernel/fs/ext4/ext4.ko.zst"),
            "kernel/fs/ext4/ext4.ko"
        );
    }

    #[test]
    fn parse_dep_alias_softdep_builtin() {
        let dep = "\
kernel/fs/ext4/ext4.ko.zst: kernel/fs/mbcache.ko.zst kernel/fs/jbd2/jbd2.ko.zst
kernel/fs/jbd2/jbd2.ko.zst:
";
        let deps = parse_modules_dep(dep);
        assert_eq!(deps["ext4"].deps, vec!["mbcache", "jbd2"]);
        assert!(deps["jbd2"].deps.is_empty());

        let alias = "\
# comment
alias pci:v00008086d*sv*sd*bc01sc08i02* nvme
alias usb:v*p*d*dc*dsc*dp*ic08isc06ip50* usb-storage
";
        let aliases = parse_modules_alias(alias);
        assert_eq!(aliases.len(), 2);
        assert_eq!(aliases[1].1, "usb_storage");

        let soft = "softdep ext4 pre: crc32c post: foo-bar\n";
        let softdeps = parse_modules_softdep(soft);
        assert_eq!(softdeps["ext4"].pre, vec!["crc32c"]);
        assert_eq!(softdeps["ext4"].post, vec!["foo_bar"]);

        let builtin = "kernel/fs/squashfs/squashfs.ko\n";
        let builtins = parse_modules_builtin(builtin);
        assert!(builtins.contains("squashfs"));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(
            "pci:v00008086d*sv*sd*bc01sc08i02*",
            "pci:v00008086d0000F1A8sv00008086sd0000390Dbc01sc08i02"
        ));
        assert!(!glob_match(
            "pci:v00008086d*bc02*",
            "pci:v00008086d0000F1A8bc01sc08i02"
        ));
        assert!(glob_match("sd_[a-z]?", "sd_a1"));
        assert!(!glob_match("sd_[!a-z]?", "sd_a1"));
        assert!(glob_match("sd_[!0-9]?", "sd_a1"));
        assert!(glob_match("sd_[^0-9]?", "sd_a1"));
        assert!(glob_match(
            "pci:v*d00001001*bc01",
            "pci:v00001AF4d00001001sv00001AF4bc01"
        ));
        assert!(!glob_match(
            "pci:v*d00001001*bc02",
            "pci:v00001AF4d00001001sv00001AF4bc01"
        ));
        assert!(glob_match("sd_[a-z]?", "sd_a1"));
        // Non-ASCII fallback path
        assert!(glob_match("ü*ä?", "üfooä1"));
        assert!(!glob_match("ü[!a]?", "üa1"));
        assert!(glob_match("ü[α-ω]?", "üβ1"));
    }
}
