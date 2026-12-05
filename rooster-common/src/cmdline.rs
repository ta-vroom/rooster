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
pub struct LuksMapping {
    pub device: RootSpec,
    pub name: String,
    pub allow_discards: bool,
    pub no_read_workqueue: bool,
    pub no_write_workqueue: bool,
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
    pub luks_mappings: Vec<LuksMapping>,
    pub luks_tpm2: bool,
    pub luks_fido2: bool,
    pub selinux: bool,
    pub selinux_relabel: Option<bool>,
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
            luks_mappings: Vec::new(),
            luks_tpm2: true,
            luks_fido2: true,
            selinux: true,
            selinux_relabel: None,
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

pub fn normalize_uuid(uuid: &str) -> String {
    uuid.chars()
        .filter(|&c| c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn parse_luks_device_spec(spec: &str) -> Option<RootSpec> {
    if spec.is_empty() {
        return None;
    }
    if spec.starts_with('/')
        || spec.starts_with("UUID=")
        || spec.starts_with("PARTUUID=")
        || spec.starts_with("LABEL=")
        || spec.starts_with("PARTLABEL=")
    {
        parse_root_spec(spec)
    } else {
        Some(RootSpec::Uuid(spec.to_string()))
    }
}

fn apply_luks_options(mapping: &mut LuksMapping, opts: &str) {
    for opt in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match opt {
            "discard" | "allow-discards" => mapping.allow_discards = true,
            "no-read-workqueue" => mapping.no_read_workqueue = true,
            "no-write-workqueue" => mapping.no_write_workqueue = true,
            _ => {}
        }
    }
}

fn parse_bool_flag(val: &str) -> Option<bool> {
    if val == "0"
        || val.eq_ignore_ascii_case("false")
        || val.eq_ignore_ascii_case("no")
        || val.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else if val == "1"
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("yes")
        || val.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else {
        None
    }
}

fn mapping_matches_uuid(mapping: &LuksMapping, uuid: &str) -> bool {
    let target = normalize_uuid(uuid);
    if target.is_empty() {
        return false;
    }
    match &mapping.device {
        RootSpec::Uuid(u) | RootSpec::PartUuid(u) => normalize_uuid(u) == target,
        _ => false,
    }
}

pub fn parse_cmdline(input: &str) -> BootParams {
    let mut params = BootParams::default();
    let mut pending_luks_options: Vec<String> = Vec::new();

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
        if matches!(
            token.as_str(),
            "autorelabel" | "rd.selinux.relabel" | "rooster.selinux.relabel"
        ) {
            params.selinux_relabel = Some(true);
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
            "rd.luks.name" => {
                if let Some((spec_str, name)) = val.rsplit_once('=') {
                    if !name.is_empty() {
                        if let Some(device) = parse_luks_device_spec(spec_str) {
                            if let RootSpec::Uuid(ref u) = device {
                                if let Some(existing) = params
                                    .luks_mappings
                                    .iter_mut()
                                    .find(|m| mapping_matches_uuid(m, u))
                                {
                                    existing.name = name.to_string();
                                    continue;
                                }
                            }
                            params.luks_mappings.push(LuksMapping {
                                device,
                                name: name.to_string(),
                                allow_discards: false,
                                no_read_workqueue: false,
                                no_write_workqueue: false,
                            });
                        }
                    }
                }
            }
            "rd.luks.uuid" => {
                let uuid = val.strip_prefix("luks-").unwrap_or(val);
                if !uuid.is_empty()
                    && !params
                        .luks_mappings
                        .iter()
                        .any(|m| mapping_matches_uuid(m, uuid))
                {
                    params.luks_mappings.push(LuksMapping {
                        device: RootSpec::Uuid(uuid.to_string()),
                        name: format!("luks-{uuid}"),
                        allow_discards: false,
                        no_read_workqueue: false,
                        no_write_workqueue: false,
                    });
                }
            }
            "rd.luks.options" => {
                if !val.is_empty() {
                    pending_luks_options.push(val.to_string());
                }
            }
            "rd.luks.tpm2" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.luks_tpm2 = enabled;
                }
            }
            "rd.luks.fido2" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.luks_fido2 = enabled;
                }
            }
            "selinux" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.selinux = enabled;
                }
            }
            "autorelabel" | "rd.selinux.relabel" | "rooster.selinux.relabel" => {
                if let Some(enabled) = parse_bool_flag(val) {
                    params.selinux_relabel = Some(enabled);
                }
            }
            "cryptdevice" => {
                let mut parts = val.splitn(3, ':');
                let spec_str = parts.next().unwrap_or("");
                let name = parts.next().unwrap_or("");
                let opts = parts.next().unwrap_or("");
                if !name.is_empty() {
                    if let Some(device) = parse_root_spec(spec_str) {
                        let mut mapping = LuksMapping {
                            device,
                            name: name.to_string(),
                            allow_discards: false,
                            no_read_workqueue: false,
                            no_write_workqueue: false,
                        };
                        if !opts.is_empty() {
                            apply_luks_options(&mut mapping, opts);
                        }
                        params.luks_mappings.push(mapping);
                    }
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

    for entry in pending_luks_options {
        if let Some((uuid_prefix, opts)) = entry.split_once('=') {
            let uuid = uuid_prefix.strip_prefix("luks-").unwrap_or(uuid_prefix);
            for mapping in &mut params.luks_mappings {
                if mapping_matches_uuid(mapping, uuid) {
                    apply_luks_options(mapping, opts);
                }
            }
        } else {
            for mapping in &mut params.luks_mappings {
                apply_luks_options(mapping, &entry);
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

    #[test]
    fn parse_luks_params() {
        let p1 = parse_cmdline(
            "rd.luks.options=discard rd.luks.name=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee=cryptroot root=/dev/mapper/cryptroot",
        );
        assert_eq!(
            p1.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string()),
                name: "cryptroot".to_string(),
                allow_discards: true,
                no_read_workqueue: false,
                no_write_workqueue: false,
            }]
        );

        let p2 = parse_cmdline(
            "rd.luks.name=UUID=11112222-3333-4444-5555-666677778888=root_crypt rd.luks.options=11112222333344445555666677778888=allow-discards,no-read-workqueue",
        );
        assert_eq!(
            p2.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("11112222-3333-4444-5555-666677778888".to_string()),
                name: "root_crypt".to_string(),
                allow_discards: true,
                no_read_workqueue: true,
                no_write_workqueue: false,
            }]
        );

        let p3 =
            parse_cmdline("rd.luks.uuid=luks-deadbeef-0001 rd.luks.options=no-write-workqueue");
        assert_eq!(
            p3.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("deadbeef-0001".to_string()),
                name: "luks-deadbeef-0001".to_string(),
                allow_discards: false,
                no_read_workqueue: false,
                no_write_workqueue: true,
            }]
        );

        let p4 = parse_cmdline(
            "cryptdevice=PARTUUID=9999-8888:encroot:allow-discards,no-read-workqueue,no-write-workqueue",
        );
        assert_eq!(
            p4.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::PartUuid("9999-8888".to_string()),
                name: "encroot".to_string(),
                allow_discards: true,
                no_read_workqueue: true,
                no_write_workqueue: true,
            }]
        );

        let p5 = parse_cmdline("cryptdevice=UUID=aaaa-bbbb:plaincrypt");
        assert_eq!(
            p5.luks_mappings,
            vec![LuksMapping {
                device: RootSpec::Uuid("aaaa-bbbb".to_string()),
                name: "plaincrypt".to_string(),
                allow_discards: false,
                no_read_workqueue: false,
                no_write_workqueue: false,
            }]
        );
        assert!(p5.luks_tpm2);
        assert!(p5.luks_fido2);
    }

    #[test]
    fn parse_luks_tpm2_flag() {
        assert!(parse_cmdline("root=/dev/vda1").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=0").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=false").luks_tpm2);
        assert!(!parse_cmdline("rd.luks.tpm2=no").luks_tpm2);
        assert!(parse_cmdline("rd.luks.tpm2=0 rd.luks.tpm2=1").luks_tpm2);
    }

    #[test]
    fn parse_luks_fido2_flag() {
        assert!(parse_cmdline("root=/dev/vda1").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=0").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=false").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=no").luks_fido2);
        assert!(!parse_cmdline("rd.luks.fido2=off").luks_fido2);
        assert!(parse_cmdline("rd.luks.fido2=0 rd.luks.fido2=1").luks_fido2);
        assert!(parse_cmdline("rd.luks.fido2=0 rd.luks.fido2=yes").luks_fido2);
    }

    #[test]
    fn parse_selinux_flags() {
        let def = parse_cmdline("root=/dev/vda1");
        assert!(def.selinux);
        assert_eq!(def.selinux_relabel, None);
        assert!(def.module_params.is_empty());

        assert!(!parse_cmdline("selinux=0").selinux);
        assert!(!parse_cmdline("selinux=false").selinux);
        assert!(parse_cmdline("selinux=0 selinux=1").selinux);
        assert!(parse_cmdline("selinux=0 selinux=true").selinux);

        assert_eq!(parse_cmdline("autorelabel").selinux_relabel, Some(true));
        assert_eq!(parse_cmdline("autorelabel=0").selinux_relabel, Some(false));
        assert_eq!(parse_cmdline("autorelabel=1").selinux_relabel, Some(true));
        assert_eq!(
            parse_cmdline("autorelabel=0 autorelabel=1").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("autorelabel autorelabel=0").selinux_relabel,
            Some(false)
        );

        assert_eq!(
            parse_cmdline("rd.selinux.relabel").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("rd.selinux.relabel=0").selinux_relabel,
            Some(false)
        );
        assert_eq!(
            parse_cmdline("rd.selinux.relabel=1").selinux_relabel,
            Some(true)
        );

        assert_eq!(
            parse_cmdline("rooster.selinux.relabel").selinux_relabel,
            Some(true)
        );
        assert_eq!(
            parse_cmdline("rooster.selinux.relabel=0").selinux_relabel,
            Some(false)
        );
        assert_eq!(
            parse_cmdline("rooster.selinux.relabel=1").selinux_relabel,
            Some(true)
        );

        let mixed =
            parse_cmdline("selinux=0 autorelabel=1 rd.selinux.relabel=0 rooster.selinux.relabel=1");
        assert!(!mixed.selinux);
        assert_eq!(mixed.selinux_relabel, Some(true));
        assert!(mixed.module_params.is_empty());
    }
}
