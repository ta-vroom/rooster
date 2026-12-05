use crate::kmod::normalize_mod_name;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootSpec {
    Path(String),
    Uuid(String),
    PartUuid(String),
    Label(String),
    PartLabel(String),
    MajorMinor(u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootParams {
    pub root: Option<RootSpec>,
    pub rootfstype: Option<String>,
    pub rootflags: Vec<String>,
    pub rw: bool,
    pub init: String,
    pub rootdelay: Option<u64>,
    pub debug: bool,
    pub module_params: HashMap<String, Vec<String>>,
    pub blacklist: HashSet<String>,
}

impl Default for BootParams {
    fn default() -> Self {
        Self {
            root: None,
            rootfstype: None,
            rootflags: Vec::new(),
            rw: false,
            init: "/sbin/init".to_string(),
            rootdelay: None,
            debug: false,
            module_params: HashMap::new(),
            blacklist: HashSet::new(),
        }
    }
}

fn split_cmdline_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

fn parse_root_spec(val: &str) -> Option<RootSpec> {
    if val.is_empty() {
        return None;
    }
    if let Some(u) = val.strip_prefix("UUID=") {
        return Some(RootSpec::Uuid(u.to_string()));
    }
    if let Some(u) = val.strip_prefix("PARTUUID=") {
        return Some(RootSpec::PartUuid(u.to_string()));
    }
    if let Some(l) = val.strip_prefix("LABEL=") {
        return Some(RootSpec::Label(l.to_string()));
    }
    if let Some(l) = val.strip_prefix("PARTLABEL=") {
        return Some(RootSpec::PartLabel(l.to_string()));
    }
    if !val.starts_with('/') {
        if let Some((maj, min)) = val.split_once(':') {
            if let (Ok(maj), Ok(min)) = (maj.parse::<u32>(), min.parse::<u32>()) {
                return Some(RootSpec::MajorMinor(maj, min));
            }
        }
        if val.len() == 4 && val.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(dev) = u32::from_str_radix(val, 16) {
                return Some(RootSpec::MajorMinor(dev >> 8, dev & 0xff));
            }
        }
    }
    Some(RootSpec::Path(val.to_string()))
}

pub fn parse_cmdline(input: &str) -> BootParams {
    let mut params = BootParams::default();

    for token in split_cmdline_tokens(input) {
        if token == "ro" {
            params.rw = false;
            continue;
        }
        if token == "rw" {
            params.rw = true;
            continue;
        }
        if token == "rooster.debug" || token == "rd.debug" {
            params.debug = true;
            continue;
        }

        let Some((key, val)) = token.split_once('=') else {
            continue;
        };

        match key {
            "root" => {
                params.root = parse_root_spec(val);
            }
            "rootfstype" => {
                if !val.is_empty() {
                    params.rootfstype = Some(val.to_string());
                }
            }
            "rootflags" => {
                for flag in val.split(',').filter(|s| !s.is_empty()) {
                    params.rootflags.push(flag.to_string());
                }
            }
            "init" => {
                if !val.is_empty() {
                    params.init = val.to_string();
                }
            }
            "rootdelay" => {
                if let Ok(secs) = val.parse::<u64>() {
                    params.rootdelay = Some(secs);
                }
            }
            "rooster.debug" | "rd.debug" => {
                params.debug = val == "1"
                    || val.eq_ignore_ascii_case("true")
                    || val.eq_ignore_ascii_case("yes");
            }
            "module_blacklist" | "rd.driver.blacklist" => {
                for m in val.split(',').filter(|s| !s.is_empty()) {
                    params.blacklist.insert(normalize_mod_name(m));
                }
            }
            other => {
                if let Some((mod_name, param_name)) = other.split_once('.') {
                    // Ignore rooster.* / rd.* / systemd.* namespace keys; treat kernel module params `<mod>.<param>=<val>`.
                    if !mod_name.is_empty()
                        && !param_name.is_empty()
                        && !matches!(mod_name, "rooster" | "rd" | "systemd")
                    {
                        let norm = normalize_mod_name(mod_name);
                        params
                            .module_params
                            .entry(norm)
                            .or_default()
                            .push(format!("{param_name}={val}"));
                    }
                }
            }
        }
    }

    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_typical_cmdline() {
        let cmd = r#"BOOT_IMAGE=/vmlinuz root=UUID=1234-ABCD rootfstype=ext4 rootflags=noatime,discard rw init=/usr/lib/systemd/systemd rootdelay=2 rooster.debug module_blacklist=nouveau,pc-spkr nvme_core.default_ps_max_latency_us=0 root="LABEL=My Root""#;
        // Wait: later root= overrides earlier root=
        let p = parse_cmdline(cmd);
        assert_eq!(p.root, Some(RootSpec::Label("My Root".to_string())));
        assert_eq!(p.rootfstype.as_deref(), Some("ext4"));
        assert_eq!(p.rootflags, vec!["noatime", "discard"]);
        assert!(p.rw);
        assert_eq!(p.init, "/usr/lib/systemd/systemd");
        assert_eq!(p.rootdelay, Some(2));
        assert!(p.debug);
        assert!(p.blacklist.contains("nouveau"));
        assert!(p.blacklist.contains("pc_spkr"));
        assert_eq!(
            p.module_params.get("nvme_core").unwrap(),
            &vec!["default_ps_max_latency_us=0".to_string()]
        );
    }

    #[test]
    fn ro_rw_last_wins_default_ro() {
        assert!(!parse_cmdline("root=/dev/vda1").rw);
        assert!(parse_cmdline("ro rw").rw);
        assert!(!parse_cmdline("rw ro").rw);
    }

    #[test]
    fn parse_partuuid_and_majorminor() {
        let p1 = parse_cmdline("root=PARTUUID=deadbeef-01");
        assert_eq!(p1.root, Some(RootSpec::PartUuid("deadbeef-01".to_string())));

        let p2 = parse_cmdline("root=8:2");
        assert_eq!(p2.root, Some(RootSpec::MajorMinor(8, 2)));

        let p3 = parse_cmdline("root=0802");
        assert_eq!(p3.root, Some(RootSpec::MajorMinor(8, 2)));
    }
}
